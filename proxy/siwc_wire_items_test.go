package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"sort"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCInboundEnvelopeMatchesProtocolReaders(t *testing.T) {
	for _, fields := range []string{
		`"model":"m","input":[{"ty\u0070e":" Compaction_Trigger "},{"type":"message"}]`,
		`"model":"m","input":[{"type":"message","type":"compaction_trigger","content":"compaction_trigger"}]`,
		`"model":"m","in\u0070ut":{"type":"compaction_trigger"}`,
		`"model":"m","input":[null,true,{"type":"function_call_output","output":{"type":"compaction_trigger"}}]`,
		`"model":"m","previous_response_id":"previous","input":[]`,
		`"model":null, "input":"text"`,
		`"model":"first","mo\u0064el":"second","input":[]`,
		`"model":"m","input": [`,
	} {
		body := []byte(`{"metadata":"` + strings.Repeat("x", 34<<10) + `",` + fields + `}`)
		v := readSIWCInboundEnvelope(t.Context(), body)
		for _, key := range []string{"model", "previous_response_id"} {
			require.Equal(t, gjson.GetBytes(body, key).String(), v.value(body, key))
		}
		if !responseParserFor(t.Context()) {
			require.Nil(t, v)
			_, items, err := v.historyInput(t.Context(), body)
			want, wantErr := siwcInputItems(body)
			require.Equal(t, wantErr != nil, err != nil)
			require.Equal(t, want, items)
			continue
		}
		if v == nil {
			require.True(t, !json.Valid(body) || strings.Contains(fields, "second"))
			continue
		}
		require.Equal(t, siwcHasCompactionTrigger(gjson.GetBytes(body, "input")), v.compaction, fields)
		require.False(t, v.matches(bytes.Clone(body)))
		root, items, err := v.historyInput(t.Context(), body)
		want, wantErr := siwcInputItems(body)
		require.Equal(t, fmt.Sprint(wantErr), fmt.Sprint(err))
		require.Equal(t, want, items)
		delete(root, "model")
		require.Contains(t, v.fields, "model")
		malformed := append(bytes.Clone(body), '}')
		_, _, err = v.historyInput(t.Context(), malformed)
		require.Error(t, err)
	}
}

func TestRestartToolPairingUsesCleanedItemAndOriginalIndex(t *testing.T) {
	body := []byte(`{"input":[
		{"type":"reasoning","encrypted_content":"other-owner"},
		{"type":"function_call_output","call_id":"late","output":"keep the tool result"},
		{"type":"function_call_output","call_id":"missing","output":"orphan"},
		{"type":"function_call_output","call_id":null,"output":"standalone"},
		{"type":"function_call_output","call_id":"","output":"empty ID"},
		{"type":"tool_search_output","execution":"client","call_id":"search"},
		{"type":"function_call","call_id":"late","arguments":"{}"},
		{"type":"function_call","ty\u0070e":"tool_search_call","call_id":"search"},
		{"role":"user","content":"keep the task"}]}`)
	cleaned, _, report, err := cleanSessionRestartContext(nil, body, nil)
	require.NoError(t, err)
	require.Equal(t, 2, report.Removed["orphan_tool_output"])
	var paths []string
	for _, removed := range report.Items {
		if removed.Kind == "orphan_tool_output" {
			paths = append(paths, removed.Path)
		}
	}
	require.Equal(t, []string{"input[2]", "input[4]"}, paths)
	require.Len(t, gjson.GetBytes(cleaned, "input").Array(), 6)
	require.Contains(t, string(cleaned), "keep the tool result")
	require.Contains(t, string(cleaned), "standalone")
	require.NotContains(t, string(cleaned), "other-owner")
	unmatched := bytes.Replace(body, []byte(`"ty\u0070e":"tool_search_call"`), []byte(`"type":"function_call"`), 1)
	_, _, _, err = cleanSessionRestartContext(nil, unmatched, nil)
	require.ErrorContains(t, err, "动态工具搜索")
}

// Independent preparations must mint different private function names. Validate
// all three references before comparing every other byte and diagnostic field.
func requireEquivalentSIWCWire(t *testing.T, want, got []byte, first, second siwcRequestAdaptation) {
	t.Helper()
	if first.compactionAck != "" || second.compactionAck != "" {
		for _, frame := range []struct {
			wire []byte
			diag siwcRequestAdaptation
		}{{want, first}, {got, second}} {
			require.Equal(t, swCompactionControl, frame.diag.CompactionControl)
			name := requireSWPrivateAck(t, frame.wire)
			require.Equal(t, frame.diag.compactionAck, name)
			require.Contains(t, gjson.GetBytes(frame.wire, "instructions").Str, swCompactionInstruction(name))
			require.Equal(t, 3, bytes.Count(frame.wire, []byte(name)))
		}
		require.NotEqual(t, first.compactionAck, second.compactionAck)
		got = bytes.ReplaceAll(got, []byte(second.compactionAck), []byte(first.compactionAck))
		second.compactionAck = first.compactionAck
	}
	require.Equal(t, want, got)
	sort.Strings(first.RemovedFields)
	sort.Strings(second.RemovedFields)
	require.Equal(t, first, second)
}

func TestSIWCAttemptExpandedWireMatchesFullReplay(t *testing.T) {
	account := &auth.Account{DBID: 93}
	grant := &auth.SIWCCredentials{ClientID: "fixture", Subject: "first"}
	for _, input := range []string{
		`"large extension, small input"`,
		`[{"role":"system","content":"rules"},{"role":"user","content":"keep"}]`,
		`[{"type":"compaction_trigger"},{"role":"user","content":"summary"}]`,
		`[{"type":"function_call","name":"f","call_id":"c","arguments":{}},{"type":"function_call_output","call_id":"c","output":{"number":9007199254740993}}]`,
		`[{"role":"user","content":[{"type":"input_audio"}]}]`,
	} {
		body := []byte(`{"model":"gpt-6-astra","<extra>":"` + strings.Repeat("x", 40<<10) + `","prompt_cache_key":"seed","input":` + input + `}`)
		original := bytes.Clone(body)
		full, items, _, _, _, err := siwcExpandHistory(t.Context(), "caller", body, account.ID(), grant.OwnerID())
		require.NoError(t, err)
		facts := siwcHistoryRequestFacts{deferEncoding: true}
		deferred, retained, _, _, _, err := siwcExpandHistory(t.Context(), "caller", body, account.ID(), grant.OwnerID(), &facts)
		require.NoError(t, err)
		require.Nil(t, deferred)
		require.NotNil(t, facts.expanded)
		require.Equal(t, full, facts.fullBody(deferred))
		require.Equal(t, len(full), facts.expanded.wireSize())
		require.Equal(t, items, retained)
		// The WS attempt can select a delta, then fall back to full HTTP. In
		// particular it must not cause the HTTP cache key to be scoped twice.
		for _, previous := range []string{"", "resp_same_grant"} {
			want, d1, wantErr := prepareSIWCWireItems(t.Context(), body, items, previous, account, grant, "caller", items, nil)
			got, d2, gotErr := prepareSIWCWireItems(t.Context(), body, retained, previous, account, grant, "caller", retained, &facts)
			require.Equal(t, fmt.Sprint(wantErr), fmt.Sprint(gotErr))
			requireEquivalentSIWCWire(t, want, got, d1, d2)
		}
		legacy, d1, wantErr := prepareSIWCHTTPRequestContext(t.Context(), full, account, grant, "caller")
		actual, d2, gotErr := prepareSIWCExpandedItems(t.Context(), maps.Clone(facts.expanded.fields), retained, "", false, account, grant, "caller")
		require.Equal(t, fmt.Sprint(wantErr), fmt.Sprint(gotErr))
		requireEquivalentSIWCWire(t, legacy, actual, d1, d2)
		require.Equal(t, full, facts.fullBody(nil))
		require.Equal(t, original, body)
	}
}

func TestSIWCWireItemsMatchMaterializedRequest(t *testing.T) {
	a := &auth.Account{DBID: 93}
	v := &auth.SIWCCredentials{ClientID: "local-client", Subject: "local-subject"}
	fixtures := [][]byte{[]byte(`{"model":"gpt-6-astra","input":[{"type":"function_call_output","output":"` + strings.Repeat("example ", 16384) + `","call_id":"a"}]}`),
		[]byte(`{"model":"gpt-6-astra","input":"中文😀\nquote \"","service_tier":"priority","prompt_cache_key":"fixture"}`),
		[]byte(`{"model":"gpt-6-astra","input":[{"type":"compaction_trigger"},{"role":"user","content":"keep"}],"service_tier":"ultrafast"}`),
		[]byte(`{"model":"gpt-6-astra","input":[{"type":"reasoning","encrypted_content":"opaque-local-token","id":"r1"},{"type":"message","role":"user","content":"keep"}],"previous_response_id":"old"}`),
		[]byte(`{"model":"gpt-6-astra","input":[{"role":"system","content":"rules"},{"role":"user","content":[{"type":"input_file","filename":"local","file_data":"data:application/pdf;base64,JVBERg=="},{"type":"input_image","image_url":"data:image/png;base64,AA=="}]},{"type":"function_call","call_id":"c","name":"run","arguments":{"number":90071992547409933}},{"type":"function_call_output","call_id":"c","output":{"nested":"unchanged"}}]}`),
		[]byte(`{"model":"gpt-6-astra","in\u0070ut":[],"input":[{"role":"user","content":"x","content":"y"}]}`),
		[]byte(`{"model":"gpt-6-astra","input":[{"role":"user","content":[{"type":"input_audio"}]}]}`),
		[]byte(`{"model":"gpt-6-astra","input":[],"service_tier":{"bad":42}}`)}
	for idx, body := range fixtures {
		t.Run(fmt.Sprint(idx), func(t *testing.T) {
			original := bytes.Clone(body)
			in, err := siwcInputItems(body)
			require.NoError(t, err)
			in, err = siwcReplayItemsWithValidation(in, true)
			require.NoError(t, err)
			for _, previous := range []string{"", "resp-local"} {
				for _, start := range []int{0, len(in) / 2, len(in)} {
					wire := in[start:]
					before, _ := json.Marshal(in)
					old, err := siwcBodyWithInput(body, wire, previous)
					require.NoError(t, err)
					old, d1, e1 := prepareSIWCAccountRequestContext(t.Context(), old, true, a, v, "owner", in)
					next, d2, e2 := prepareSIWCWireItems(t.Context(), body, wire, previous, a, v, "owner", in, nil)
					require.Equal(t, fmt.Sprint(e1), fmt.Sprint(e2))
					requireEquivalentSIWCWire(t, old, next, d1, d2)
					after, _ := json.Marshal(in)
					require.Equal(t, before, after)
					require.Equal(t, original, body)
				}
			}
		})
	}
}
