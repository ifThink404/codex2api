package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCCheckpointHintRoundTrip(t *testing.T) {
	for _, mode := range []string{"ws", "http", "auto"} {
		for _, variant := range []string{"matching", "different-prefix", "other-checkpoint", "override", "other-thread", "expired", "hosted-search", "shortened-history", "new-grant", "blank", "null", "foreign-token"} {
			t.Run(mode+"/"+variant, func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				a.SIWCTransport = mode
				h := &Handler{db: newTestModelRegistryDB(t)}
				h.siwcOnce.Do(func() { h.siwcRuntime = e })
				var latest *siwcCheckpointPrefix
				call := func(session string, items []any, extra gin.H, token string) gjson.Result {
					t.Helper()
					v := gin.H{"model": "gpt-6-astra", "stream": true, "input": items}
					for k, x := range extra {
						v[k] = x
					}
					body, err := json.Marshal(v)
					require.NoError(t, err)
					c, _ := gin.CreateTestContext(httptest.NewRecorder())
					c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil).WithContext(ensureTransportTrace(t.Context()))
					c.Set(contextAPIKeyID, int64(91))
					c.Request.Header.Set("Session-Id", session)
					h.resolveRequestSessionIdentityForContext(c, body)
					ctx := context.WithValue(c.Request.Context(), transportOwnerContextKey{}, token)
					require.Equal(t, "thread", ctx.Value(siwcBindingKey{}).(*siwcRequestBinding).transportScopeKind)
					r, err := ExecuteSIWCRequest(ctx, a, body, "proxy-a")
					require.NoError(t, err)
					defer r.Body.Close()
					var out gjson.Result
					err = ReadSSEStreamWithEvent(r.Body, func(_ string, data []byte) bool {
						if gjson.GetBytes(data, "type").Str == "response.completed" {
							out = gjson.GetBytes(data, "response")
						}
						return true
					})
					require.NoError(t, err)
					require.NotEmpty(t, out.Get("id").Str)
					latest = snapshotUpstreamTrace(ctx).Transport.SIWC.Adaptation.CheckpointPrefix
					return out
				}
				prefix := gin.H{"type": "message", "role": "developer", "content": strings.Repeat("static ", 1400)}
				input := []any{prefix, gin.H{"role": "user", "content": "earlier-private-turn"}}
				start := call(testRootSessionA, input, gin.H{"prompt_cache_key": "lab-template"}, "same")
				m.mu.Lock()
				m.output = json.RawMessage(siwcTestCompactOutput)
				m.mu.Unlock()
				summary := call(testRootSessionA, []any{gin.H{"type": "compaction_trigger"}}, gin.H{"previous_response_id": start.Get("id").Str}, "same")
				m.mu.Lock()
				m.output = nil
				m.mu.Unlock()
				checkpoint := summary.Get("output.0")
				require.Equal(t, "compaction", checkpoint.Get("type").Str)
				next := []any{prefix, json.RawMessage(checkpoint.Raw), gin.H{"role": "user", "content": "after"}}
				session := testRootSessionA
				token := "same"
				extra := gin.H{}
				switch variant {
				case "override":
					extra["prompt_cache_key"] = "new-namespace"
				case "blank":
					extra["prompt_cache_key"] = ""
				case "null":
					extra["prompt_cache_key"] = nil
				case "different-prefix":
					next[0] = gin.H{"type": "message", "role": "developer", "content": "changed only this message"}
				case "other-thread", "new-grant", "foreign-token", "other-checkpoint":
					// Different authorization domains cannot use a genuine opaque handle.
					// Inspect the pre-projection hint boundary without replaying foreign state.
					for i := range e.checkpointHints.slots {
						ptr := e.checkpointHints.slots[i].Load()
						if ptr == nil {
							continue
						}
						if variant == "other-checkpoint" {
							v := *ptr
							v.checkpoint[0] ^= 0xff
							e.checkpointHints.slots[i].Store(&v)
						}
					}
					switch variant {
					case "other-thread":
						session = testRootSessionB
						next = []any{prefix, gin.H{"role": "user", "content": "after"}}
					case "foreign-token":
						token = "other"
					case "new-grant":
						old := e.credentials
						e.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
							x, n, err := old(ctx, a, rejected)
							x.ClientID = "other-grant"
							return x, n, err
						}
						next = []any{prefix, gin.H{"role": "user", "content": "after"}}
					}
				case "expired":
					for i := range e.checkpointHints.slots {
						if p := e.checkpointHints.slots[i].Load(); p != nil {
							v := *p
							v.expires = time.Now().Add(-time.Second)
							e.checkpointHints.slots[i].Store(&v)
						}
					}
				case "hosted-search":
					extra["tools"] = []gin.H{{"type": "web_search", "external_web_access": false}}
				case "shortened-history":
					next = []any{json.RawMessage(checkpoint.Raw), gin.H{"role": "user", "content": "after"}}
				}
				call(session, next, extra, token)
				seen := m.snapshot()
				require.Len(t, seen, 3)
				key := func(n int) string { return gjson.GetBytes(seen[n].Body, "prompt_cache_key").Str }
				require.NotEmpty(t, key(0))
				require.Equal(t, key(0), key(1))
				expected := variant == "different-prefix" || variant == "matching" || variant == "hosted-search" || variant == "shortened-history"
				require.Equal(t, expected, key(0) == key(2))
				require.False(t, gjson.GetBytes(seen[2].Body, "previous_response_id").Exists())
				require.NotContains(t, string(seen[2].Body), "earlier-private-turn")
				if expected {
					require.NotNil(t, latest)
					require.True(t, latest.KeyRestored)
					switch variant {
					case "shortened-history":
						require.Equal(t, "checkpoint_first", latest.Result)
					case "different-prefix":
						require.Equal(t, "changed", latest.Result)
						require.Equal(t, "message", latest.ChangedType)
						require.Zero(t, latest.MatchedItems)
					default:
						require.Equal(t, "same", latest.Result)
						require.Equal(t, 1, latest.MatchedItems)
					}
					require.Contains(t, string(seen[2].Body), "native-checkpoint")
					require.NotContains(t, string(seen[2].Body), "lab-template")
				}
			})
		}
	}
}

func TestSIWCFullHistoryDeltaKeepsLastScopedKey(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	h := &Handler{}
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	for i := 0; i < 2; i++ {
		input := []gin.H{{"role": "user", "content": "test"}}
		body := gin.H{"model": "gpt-6-astra", "stream": true}
		if i == 0 {
			body["prompt_cache_key"] = "custom"
		} else {
			input = append(input, gin.H{"type": "message", "role": "assistant", "content": []gin.H{{"type": "output_text", "text": "ok"}}}, gin.H{"role": "user", "content": "second"})
		}
		body["input"] = input
		raw, _ := json.Marshal(body)
		c := siwcCacheOnlyContext(h, t.Context(), raw, "Session-Id")
		r, err := ExecuteSIWCRequest(c.Request.Context(), a, raw, "proxy-a")
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		require.NoError(t, err)
	}
	req := m.snapshot()
	require.Len(t, req, 2)
	require.NotEmpty(t, gjson.GetBytes(req[1].Body, "previous_response_id").Str)
	require.Equal(t, gjson.GetBytes(req[0].Body, "prompt_cache_key").Str, gjson.GetBytes(req[1].Body, "prompt_cache_key").Str)
}
