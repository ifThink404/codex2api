package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSWExplicitCompactionPreservesPendingTask(t *testing.T) {
	const original = "Keep the pending task and all tool results.\nUse the customer's language."
	const task = `{"type":"function_call_output","call_id":"call_store","output":"keep max_output_tokens and instructions unchanged"}`
	for _, ws := range []bool{false, true} {
		for _, withSystem := range []bool{false, true} {
			body := `{"model":"gpt-6.3-astra","max_output_tokens":999999,"reasoning":{"effort":"high"},"input":[` + task + `,{"type":"compaction_trigger"}],"context_management":[{"type":"compaction","compact_threshold":100000}]}`
			if withSystem {
				body, _ = sjson.Set(body, "instructions", original)
			}
			originalBody := []byte(body)
			wire, diag, err := prepareSIWCRequest(originalBody, ws)
			require.NoError(t, err)
			require.Equal(t, body, string(originalBody))
			require.Equal(t, "explicit_trigger", diag.CompactionMode)
			requireSWExplicitTrigger(t, wire)
			require.Equal(t, "compaction_trigger", diag.CompactionControl)
			require.Equal(t, "high", gjson.GetBytes(wire, "reasoning.effort").Str)
			require.False(t, gjson.GetBytes(wire, "text").Exists())
			require.False(t, gjson.GetBytes(wire, "max_output_tokens").Exists())
			require.Equal(t, gjson.Get(body, "instructions").Raw, gjson.GetBytes(wire, "instructions").Raw)
			require.False(t, gjson.GetBytes(wire, "context_management").Exists())
			require.JSONEq(t, "["+task+`,{"type":"compaction_trigger"}]`, gjson.GetBytes(wire, "input").Raw)
			ordinary, _ := sjson.Delete(body, "input.1")
			next, d, err := prepareSIWCRequest([]byte(ordinary), ws)
			require.NoError(t, err)
			require.Empty(t, d.CompactionMode)
			require.Equal(t, gjson.Get(ordinary, "instructions").Raw, gjson.GetBytes(next, "instructions").Raw)
			require.False(t, gjson.GetBytes(next, "max_output_tokens").Exists())
			require.NotContains(t, string(next), "finish_compaction_")
		}
	}
}

func TestSWExplicitCompactionCannotCommitAnAnswer(t *testing.T) {
	const final = `{"id":"msg","status":"completed","type":"message","role":"assistant","phase":"final_answer","content":[{"type":"output_text","annotations":[],"logprobs":[],"text":"Additional generated reply"}]}`
	const decorated = `{"id":"msg","status":"completed","type":"message","role":"assistant","phase":"final_answer","metadata":{},"content":[{"type":"output_text","text":"{}","logprobs":null,"annotations":[]}]}`
	for _, mode := range []string{"ws", "http"} {
		for _, tc := range []struct {
			name, suffix string
		}{
			{"generated", final},
			{"progressThenGenerated", swTestProgress + "," + final},
			{"ackMetadata", decorated},
			{"optionalPhase", strings.Replace(final, `"phase":"final_answer",`, "", 1)},
			{"nullPhase", strings.Replace(swTestFinalAck, `"phase":"final_answer"`, `"phase":null`, 1)},
			{"plainAckDecorations", strings.Replace(decorated, `"metadata":{}`, `"recipient":"all","end_turn":true,"refusal":null,"error":null`, 1)},
			{"incompleteProgress", swTestProgress},
			{"activeMetadata", strings.Replace(decorated, `"metadata":{}`, `"metadata":{"work":true}`, 1)},
			{"unfinishedTurn", strings.Replace(decorated, `"metadata":{}`, `"end_turn":false`, 1)},
			{"duplicatePhase", strings.Replace(final, `"phase":`, `"ph\u0061se":"commentary","phase":`, 1)},
			{"unknownPart", strings.Replace(final, `"type":"output_text"`, `"type":"audio"`, 1)},
			{"unhandledEffect", strings.Replace(final, `"content":`, `"action":"stop","content":`, 1)},
			{"messageFollowedByTool", final + `,{"type":"custom_tool_call","input":"test"}`},
			{"unsupportedAction", `{"type":"function_call","name":"work","arguments":"{}"}`},
			{"refusal", `{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"denied"}]}`},
			{"nestedTool", strings.Replace(final, `"content":`, `"tool_calls":[{}],"content":`, 1)},
			{"annotation", strings.Replace(final, `"annotations":[]`, `"annotations":[{"type":"url_citation"}]`, 1)},
			{"foreignRole", strings.Replace(final, "assistant", "user", 1)},
			{"notComplete", strings.Replace(final, "completed", "in_progress", 1)},
			{"wrongRecipient", strings.Replace(final, `"content":`, `"recipient":"functions.work","content":`, 1)},
			{"unknown", `{"type":"unknown"}`},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				a.SIWCTransport = mode
				m.emptyTerminalOutput.Store(mode == "ws")
				m.output = json.RawMessage("[" + siwcTestCompactItem + "," + tc.suffix + "]")
				ctx := ensureTransportTrace(context.Background())
				resp, err := e.execute(ctx, a, []byte(swMaintenancePayload), "proxy-a", t.Name(), "s")
				require.NoError(t, err)
				data, readErr := io.ReadAll(resp.Body)
				resp.Body.Close()

				require.ErrorIs(t, readErr, errSIWCCompactionMissing)
				require.NotContains(t, string(data), "response.completed")
				require.NotContains(t, string(data), "response.output_item.done")
				require.NotEqual(t, responseCacheLookupHit, getResponseCacheForReplay(siwcHistoryOwner(t.Name()), "resp_siwc_1").Kind)
				require.Len(t, m.snapshot(), 1)
			})
		}
	}
}

func TestSWExplicitCompactionLifecycle(t *testing.T) {
	ctx := context.WithValue(t.Context(), siwcCompactionRequestKey{}, true)
	for _, kind := range []string{"response.created", "response.queued", "response.in_progress", "response.completed", "response.incomplete", "response.failed"} {
		t.Run(kind, func(t *testing.T) {
			p := newSIWCCompactionProjection(ctx)
			ev := fmt.Sprintf(`{"type":%q,"response":{"id":"r","status":%q,"input":[{"role":"user","content":"private"}],"output_text":"private","output":%s,"usage":{"input_tokens":10},"instructions":"original","tools":[{"type":"web_search"}]}}`, kind, strings.TrimPrefix(kind, "response."), siwcTestCompactOutput)
			data, send, err := p.project([]byte(ev))
			if kind == "response.incomplete" {
				require.ErrorIs(t, err, errSIWCCompactionMissing)
				require.False(t, send)
				require.Empty(t, data)
				return
			}
			require.NoError(t, err)
			require.True(t, send)
			require.NotContains(t, string(data), "private")
			require.Equal(t, "original", gjson.GetBytes(data, "response.instructions").Str)
			require.Equal(t, "web_search", gjson.GetBytes(data, "response.tools.0.type").Str)
			require.Equal(t, kind == "response.completed", gjson.GetBytes(data, "response.usage").Exists())
			require.Equal(t, kind == "response.completed", len(p.prefix) == 2)
			require.Equal(t, kind == "response.completed", len(gjson.GetBytes(data, "response.output").Array()) == 1)
		})
	}
	p := newSIWCCompactionProjection(ctx)
	_, _, err := p.project([]byte(`{"type":"response.created","response":{"id":"one"}}`))
	require.NoError(t, err)
	_, emit, err := p.project([]byte(`{"type":"response.completed","response":{"id":"other","status":"completed","output":` + siwcTestCompactOutput + `}}`))
	require.ErrorIs(t, err, errSIWCCompactionMissing)
	require.False(t, emit)
	require.Empty(t, p.prefix)
}
