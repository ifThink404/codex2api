package proxy

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSWCompactionKeepsRenderedPrefix(t *testing.T) {
	const payload = `{"model":"gpt-6.3-astra","prompt_cache_key":"cache-test","instructions":"Remember the two markers.","reasoning":{"effort":"high","context":"all_turns"},"text":{"verbosity":"low"},"parallel_tool_calls":true,"tool_choice":"auto","tools":[{"type":"web_search","search_content_types":["text","image"]},{"type":"function","name":"read_note","parameters":{"type":"object"}}],"input":[{"role":"developer","content":"Keep all results."},{"type":"function_call","call_id":"call_notes","name":"read_note","arguments":"{}"},{"type":"function_call_output","call_id":"call_notes","output":"data"}]}`
	for _, ws := range []bool{false, true} {
		for _, effort := range []string{"high", "max", "disabled"} {
			t.Run(fmt.Sprintf("ws=%t/%s", ws, effort), func(t *testing.T) {
				a := &auth.Account{DBID: 83, UpstreamType: auth.UpstreamSIWC}
				body, err := sjson.Set(payload, "reasoning.effort", effort)
				require.NoError(t, err)
				ordinary, _, err := prepareSIWCAccountRequest([]byte(body), ws, a, &auth.SIWCCredentials{ClientID: "grant", Subject: "subscriber"}, "owner")
				require.NoError(t, err)
				triggered := appendCompactionTriggerToResponsesBody([]byte(body))
				original := string(triggered)
				compact, diag, err := prepareSIWCAccountRequest(triggered, ws, a, &auth.SIWCCredentials{ClientID: "grant", Subject: "subscriber"}, "owner")
				require.NoError(t, err)
				require.Equal(t, original, string(triggered))
				require.Equal(t, "compaction_trigger", diag.CompactionControl)
				require.False(t, diag.waitsForReasoning(compact), "maintenance must complete even on a persistent thread")
				requireSWExplicitTrigger(t, compact)
				require.Equal(t, siwcCacheContext(ordinary), siwcCacheContext(compact))
				for _, field := range []string{"instructions", "tools", "prompt_cache_key", "parallel_tool_calls", "reasoning", "text"} {
					require.Equal(t, gjson.GetBytes(ordinary, field).Raw, gjson.GetBytes(compact, field).Raw, field)
				}
				require.NotContains(t, string(compact), "cache-test")
				before := gjson.GetBytes(ordinary, "input").Array()
				after := gjson.GetBytes(compact, "input").Array()
				require.Len(t, after, len(before)+1)
				for i := range before {
					require.Equal(t, before[i].Raw, after[i].Raw)
				}
				again, _, err := prepareSIWCAccountRequest(triggered, ws, a, &auth.SIWCCredentials{ClientID: "grant", Subject: "subscriber"}, "owner")
				require.NoError(t, err)
				require.Equal(t, compact, again)
				other, _, err := prepareSIWCAccountRequest(triggered, ws, a, &auth.SIWCCredentials{ClientID: "other", Subject: "subscriber"}, "owner")
				require.NoError(t, err)
				require.NotEqual(t, siwcCacheContext(compact).CacheKeyHash, siwcCacheContext(other).CacheKeyHash)
			})
		}
	}
}

func TestSWRepeatedCompactionDeltaAndReplay(t *testing.T) {
	for _, mode := range []string{"ws", "http"} {
		t.Run(mode, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = mode
			const base = `{"model":"gpt-6-astra","prompt_cache_key":"same","instructions":"Keep notes.","reasoning":{"effort":"high"},"tools":[{"type":"function","name":"read_notes","parameters":{"type":"object"}}]}`
			request := func(prev, item string) string {
				s, err := sjson.SetRaw(base, "input", "["+item+"]")
				require.NoError(t, err)
				if prev != "" {
					s, err = sjson.Set(s, "previous_response_id", prev)
					require.NoError(t, err)
				}
				return s
			}
			prev := siwcTestCall(t, e, a, t.Name(), request("", `{"role":"user","content":"original history"}`))
			baseline := siwcCacheContext(m.snapshot()[0].Body)
			for i := 0; i < 2; i++ {
				checkpoint := fmt.Sprintf(`{"type":"compaction","encrypted_content":"keep-%d"}`, i)
				m.mu.Lock()
				m.output = json.RawMessage("[" + checkpoint + "]")
				m.mu.Unlock()
				id := siwcTestCall(t, e, a, t.Name(), request(prev, `{"type":"compaction_trigger"}`))
				seen := m.snapshot()
				wire := seen[len(seen)-1].Body
				requireSWExplicitTrigger(t, wire)
				require.Equal(t, baseline, siwcCacheContext(wire))
				if mode == "ws" {
					require.Equal(t, prev, gjson.GetBytes(wire, "previous_response_id").Str)
					require.EqualValues(t, 1, gjson.GetBytes(wire, "input.#").Int(), "only the trigger belongs on a matched delta")
				}
				m.mu.Lock()
				m.output = nil
				m.mu.Unlock()
				prev = siwcTestCall(t, e, a, t.Name(), request(id, `{"role":"user","content":"continue"}`))
				seen = m.snapshot()
				next := seen[len(seen)-1].Body
				require.False(t, gjson.GetBytes(next, "previous_response_id").Exists())
				require.Equal(t, "read_notes", gjson.GetBytes(next, "input.0.tools.0.name").Str)
				require.Equal(t, fmt.Sprintf("keep-%d", i), gjson.GetBytes(next, "input.1.encrypted_content").Str)
				require.NotContains(t, string(next), "compaction_trigger")
				require.NotContains(t, string(next), "original history")
				require.NotContains(t, string(next), "maintenance response")
				require.NotContains(t, string(next), "finish_compaction_")
			}
		})
	}
}
