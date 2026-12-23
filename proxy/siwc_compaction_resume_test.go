package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Reproduce the old failure boundary: a matched delta, a completed tool
// result, explicit compaction, then a new window with no new user request.
func TestSWCompactionResumePendingTask(t *testing.T) {
	const base = `{"model":"gpt-6-astra","instructions":"Finish the report.","reasoning":{"effort":"xhigh"},"tools":[{"type":"function","name":"read_note","parameters":{"type":"object"}},{"type":"web_search","external_web_access":false}]`
	const pending = `{"type":"function_call","call_id":"call_check","name":"read_note","arguments":"{}"},{"type":"function_call_output","call_id":"call_check","output":"verified"}`
	const action = `{"type":"function_call","name":"read_note","arguments":"{}","call_id":"call_next","status":"completed"}`
	const report = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"both codes verified"}]}`
	for _, mode := range []string{"http", "ws"} {
		for _, byID := range []bool{true, false} {
			for _, result := range []struct{ kind, output, visible string }{
				{"text", report, "both codes verified"},
				{"tool_call", action, "call_next"},
				// A real JSON answer must pass through, even after a checkpoint.
				{"empty_object", swTestFinalAck, `"text":"{}"`},
			} {
				t.Run(fmt.Sprintf("%s/%t/%s", mode, byID, result.kind), func(t *testing.T) {
					e, a, m := siwcTestRuntime(t)
					a.SIWCTransport = mode
					m.emptyTerminalOutput.Store(true)
					before := siwcTestCall(t, e, a, t.Name(), base+`,"input":[{"role":"user","content":"Check both codes."}]}`)
					m.mu.Lock()
					m.output = json.RawMessage(siwcTestCompactOutput)
					m.mu.Unlock()
					compact := siwcTestCall(t, e, a, t.Name(), fmt.Sprintf(base+`,"previous_response_id":%q,"input":[%s,{"type":"compaction_trigger"}],"context_management":[{"type":"compaction","compact_threshold":1000}]}`, before, pending))
					m.mu.Lock()
					m.output = json.RawMessage("[" + result.output + "]")
					m.mu.Unlock()
					task := base + `,"input":[{"role":"developer","content":"Use the project settings."},` + siwcTestCompactItem + `]}`
					if byID {
						task = fmt.Sprintf(base+`,"previous_response_id":%q,"input":[]}`, compact)
					}
					ctx := ensureTransportTrace(t.Context())
					resp, err := e.execute(ctx, a, []byte(task), "proxy-a", t.Name(), "session-a")
					require.NoError(t, err)
					b, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					require.NoError(t, err)
					require.Contains(t, string(b), result.visible)
					require.Contains(t, string(b), "response.completed")
					d := snapshotUpstreamTrace(ctx).Transport
					require.Nil(t, d.CompactionResult)
					require.NotNil(t, d.SIWC)
					require.Equal(t, result.kind, d.SIWC.CompactionResume)
					raw, err := json.Marshal(d.SIWC)
					require.NoError(t, err)
					require.NotContains(t, string(raw), "both codes verified")
					require.NotContains(t, string(raw), "native-checkpoint")
					seen := m.snapshot()
					require.Len(t, seen, 3)
					requireSWExplicitTrigger(t, seen[1].Body)
					if mode == "ws" {
						require.Equal(t, before, gjson.GetBytes(seen[1].Body, "previous_response_id").Str)
					}
					require.Contains(t, string(seen[1].Body), "verified")
					after := string(seen[2].Body)
					require.Contains(t, after, "native-checkpoint")
					require.Contains(t, after, "additional_tools")
					require.Contains(t, after, "web_search")
					require.NotContains(t, after, "maintenance response")
					require.NotContains(t, after, "compaction_trigger")
					require.NotContains(t, after, "call_check")
					require.NotContains(t, after, "previous_response_id")
					require.NotContains(t, after, "compact_threshold")
					require.NotContains(t, after, `"tool_choice":"none"`)
					if result.kind == "tool_call" {
						m.mu.Lock()
						m.output = json.RawMessage("[" + report + "]")
						m.mu.Unlock()
						last := siwcTestCall(t, e, a, t.Name(), base+`,"previous_response_id":"resp_siwc_3","input":[{"type":"function_call_output","call_id":"call_next","output":"ready"}]}`)
						require.NotEmpty(t, last)
						require.Len(t, m.snapshot(), 4)
						require.Contains(t, string(m.snapshot()[3].Body), "ready")
					}
				})
			}
		}
	}
}

func TestSWCompactionResumeDiagnosticScope(t *testing.T) {
	for _, tc := range []struct {
		tail string
		want bool
	}{
		{"", true},
		{`,{"type":"message","role":"user","content":"what next?"}`, true},
		{`,{"role":"assistant","content":"earlier response"},{"role":"user","content":"follow up"}`, false},
		{`,{"type":"reasoning","summary":[]}`, false},
		{`,{"type":"compaction_trigger"}`, false},
	} {
		_, d, err := prepareSIWCRequest([]byte(`{"model":"gpt-6-astra","input":[`+siwcTestCompactItem+tc.tail+`]}`), false)
		require.NoError(t, err)
		require.Equal(t, tc.want, d.resumesCompaction)
	}
	for _, tc := range []struct{ parts, kind string }{
		{`"{"," }"`, "empty_object"},
		{`"   { }","more"`, "text"},
		{`"{}{}"`, "text"},
		{`"{ "`, "text"},
		{`"{}","    "`, "empty_object"},
		{`" "`, "no_text"},
		{`"plain"`, "text"},
	} {
		var parts []string
		for _, item := range gjson.Parse("[" + tc.parts + "]").Array() {
			parts = append(parts, `{"type":"output_text","text":`+item.Raw+`}`)
		}
		v := gjson.Parse(`[{"type":"reasoning"},{"type":"message","content":[` + strings.Join(parts, ",") + `]}]`)
		require.Equal(t, tc.kind, swResumeOutputKind(v), tc.parts)
	}
}
