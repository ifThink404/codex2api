package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSWLocalSummaryOnlyCarriesMatchingScopedCacheKey(t *testing.T) {
	for _, transport := range []string{"ws", "http", "auto"} {
		for _, scenario := range []string{"return", "explicit", "clear", "null", "modified", "wrong_role", "other_thread", "other_token", "ordinary", "different_tools", "failed_proof", "next_turn", "checkpoint", "new_image"} {
			t.Run(transport+"/"+scenario, func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				a.SIWCTransport = transport
				h := &Handler{}
				h.siwcOnce.Do(func() { h.siwcRuntime = e })
				const summary = "A summary of the previous working session.\nThe current request is still open."
				const prefix = "Another language model started to solve this problem. Test fixture.\n"
				call := func(thread, token string, request gin.H, local bool) *siwcContinuationDiagnostic {
					t.Helper()
					raw, err := json.Marshal(request)
					require.NoError(t, err)
					c, _ := gin.CreateTestContext(httptest.NewRecorder())
					c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
					c.Request.Header.Set("Session-Id", thread)
					c.Set(contextAPIKeyID, int64(99))
					if local {
						c.Request.Header.Set("X-Codex-Turn-Metadata", `{"request_kind":"compaction"}`)
					}
					cacheRequestCompactionMeta(c, requestCompactionMetaForHTTP(c, raw))
					h.resolveRequestSessionIdentityForContext(c, raw)
					binding := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
					require.Equal(t, local, binding.localSummary)
					ctx := context.WithValue(c.Request.Context(), transportOwnerContextKey{}, token)
					_, d := siwcAffinityCall(t, ctx, e, a, t.Name(), thread, string(raw))
					return d
				}
				output, err := json.Marshal([]gin.H{{"type": "message", "role": "assistant", "content": []gin.H{{"type": "output_text", "text": summary}}}})
				require.NoError(t, err)
				if scenario == "failed_proof" {
					output = []byte(`[{"type":"function_call","name":"tool","arguments":"{}","call_id":"call1"}]`)
				}
				m.output = output
				summarize := gin.H{"model": "gpt-6-astra", "input": []any{gin.H{"type": "message", "role": "user", "content": "pre-summary input"}}, "prompt_cache_key": "first-client-key"}
				first := call(testRootSessionA, "token-a", summarize, scenario != "ordinary")
				m.mu.Lock()
				m.output = nil
				m.mu.Unlock()
				session, token := testRootSessionA, "token-a"
				msg := gin.H{"type": "message", "role": "user", "content": []gin.H{{"type": "input_text", "text": prefix + summary}}}
				after := gin.H{"model": "gpt-6-astra", "input": []any{msg, gin.H{"type": "message", "role": "user", "content": "continue"}}}
				switch scenario {
				case "explicit":
					after["prompt_cache_key"] = "other-key"
				case "clear":
					after["prompt_cache_key"] = ""
				case "null":
					after["prompt_cache_key"] = nil
				case "modified":
					msg["content"] = []gin.H{{"type": "input_text", "text": prefix + summary + "changed"}}
				case "wrong_role":
					msg["role"] = "developer"
				case "other_thread":
					session = testRootSessionB
				case "other_token":
					token = "token-b"
				case "different_tools":
					after["tools"] = []gin.H{{"type": "function", "name": "only_current", "parameters": gin.H{"type": "object"}}}
				case "checkpoint":
					after["input"] = []any{msg, gin.H{"type": "compaction", "encrypted_content": "fixture"}}
				case "new_image":
					image := "data:image/png;base64," + strings.Repeat("WXYZ", 70000)
					after["input"] = []any{msg, gin.H{"type": "message", "role": "user", "content": []gin.H{{"type": "input_image", "image_url": image}}}}
				case "next_turn":
					call(session, token, gin.H{"model": "gpt-6-astra", "input": "unrelated"}, false)
				}
				res := call(session, token, after, false)
				expect := scenario == "return" || scenario == "different_tools" || scenario == "new_image"
				require.Equal(t, expect, res.SummaryKeyRestored)
				seen := m.snapshot()
				want := 2
				if scenario == "next_turn" {
					want++
				}
				require.Len(t, seen, want)
				wire := seen[len(seen)-1].Body
				got := gjson.GetBytes(wire, "prompt_cache_key").String()
				start := gjson.GetBytes(seen[0].Body, "prompt_cache_key").String()
				require.NotEmpty(t, start)
				require.Equal(t, expect, got == start)
				require.Equal(t, expect, first.CacheContext.CacheKeyHash == res.CacheContext.CacheKeyHash)
				require.False(t, gjson.GetBytes(wire, "previous_response_id").Exists())
				require.NotContains(t, string(wire), "pre-summary input")
				require.NotContains(t, string(wire), "compaction_trigger")
				if scenario == "different_tools" {
					require.Contains(t, string(wire), "only_current")
				}
				trace, err := json.Marshal(res)
				require.NoError(t, err)
				require.NotContains(t, string(trace), "A summary of the previous working session")
				require.NotContains(t, string(trace), start)
				if scenario == "return" {
					// A full replay over HTTP has no live socket to carry the key.
					after["input"] = append(after["input"].([]any), gin.H{"type": "message", "role": "user", "content": "one more"})
					next := call(session, token, after, false)
					require.Equal(t, first.CacheContext.CacheKeyHash, next.CacheContext.CacheKeyHash)
					after["prompt_cache_key"] = "replacement"
					require.False(t, call(session, token, after, false).SummaryKeyRestored)
					delete(after, "prompt_cache_key")
					require.False(t, call(session, token, after, false).SummaryKeyRestored)
				}
			})
		}
	}
}
