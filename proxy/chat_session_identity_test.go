package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Exercise the public ingress and actual outbound executor. Body identity must
// survive Chat translation locally without forwarding arbitrary client metadata.
func TestChatAndResponsesKeepBodySessionAcrossUpstreams(t *testing.T) {
	for _, route := range []string{"siwc", "codex", "bps"} {
		for _, chat := range []bool{true, false} {
			for _, carrier := range []string{"prompt_cache_key", "client_metadata"} {
				t.Run(fmt.Sprintf("%s/chat=%t/%s", route, chat, carrier), func(t *testing.T) {
					h, _, account, mock := siwcTestHandler(t)
					previousRuntime, previousResin := CurrentRuntimeSettings(), GetResinConfig()
					t.Cleanup(func() { ApplyRuntimeSettings(previousRuntime); SetResinConfig(previousResin) })
					ApplyRuntimeSettings(DefaultRuntimeSettings())
					t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
					h.store.SetAffinityMode("strict")
					if route != "siwc" {
						h.store.RemoveAccount(account.ID())
						account = &auth.Account{DBID: 91, AccountID: accountIdentitySampleAccount, AccessToken: "mock-native-token", Status: auth.StatusReady, Models: []string{"gpt-6-astra"}}
						if route == "bps" {
							account.CodexBPS, account.CodexFingerprintMode = true, auth.CodexFingerprintModeSession
						}
						h.store.AddAccount(account)
						upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							body, err := io.ReadAll(r.Body)
							if err != nil {
								w.WriteHeader(500)
								return
							}
							mock.record("http", 0, body, r.Header)
							stickyFailureSuccess(w)
						}))
						t.Cleanup(upstream.Close)
						SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "chat-identity-test"})
					}
					root := testRootSessionA
					key := sessionAffinityKey(root, 7)
					h.store.BindSessionAffinity(key, account, "")
					for round := 0; round < 2; round++ {
						body := map[string]any{"model": "gpt-6-astra", "stream": true}
						endpoint := "/v1/responses"
						messages := []any{map[string]any{"role": "user", "content": fmt.Sprintf("history compacted to round %d", round)}}
						if chat {
							endpoint, body["messages"] = "/v1/chat/completions", messages
						} else {
							body["input"] = messages
						}
						if carrier == "prompt_cache_key" {
							body[carrier] = root
						} else {
							body[carrier] = map[string]string{"session_id": root, "thread_id": root, "thread_source": "user", "request_kind": "turn"}
							if round == 1 {
								body[carrier] = map[string]string{"session_id": root, "thread_id": testLeafSessionA, "parent_thread_id": root, "thread_source": "agent_created_thread", "request_kind": "turn"}
							}
						}
						body["metadata"] = map[string]string{"private": "never-forward-this-value"}
						encoded, err := json.Marshal(body)
						require.NoError(t, err)
						w := httptest.NewRecorder()
						c, _ := gin.CreateTestContext(w)
						c.Set(contextAPIKeyID, int64(7))
						c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
						c.Request = httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(encoded))
						c.Request.Header.Set("Authorization", "Bearer sk-siwc-test-7")
						c.Request.Header.Set("Idempotency-Key", fmt.Sprintf("request-%d", round))
						if chat {
							h.ChatCompletions(c)
						} else {
							h.Responses(c)
						}
						require.Equal(t, 200, w.Code, w.Body.String())
						resolved := usageRequestDiagnosticState(c).Resolved
						require.NotNil(t, resolved)
						require.Equal(t, root, resolved.RootID)
						require.True(t, resolved.Stable)
						if round == 0 || carrier == "prompt_cache_key" {
							require.Equal(t, hashRiskIdentity(key), resolved.AffinityKeyHash)
						}
						binding := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
						require.Equal(t, root, binding.session, "account, agent and transport must use the same stable root")
						if round == 1 && carrier == "client_metadata" {
							require.True(t, resolved.Related, "body-only child metadata must follow the main account")
							require.Equal(t, "thread", binding.transportScopeKind)
						}
					}
					seen := mock.snapshot()
					require.Len(t, seen, 2, "one upstream inference per caller request")
					if route == "siwc" {
						cacheKey := gjson.GetBytes(seen[0].Body, "prompt_cache_key").String()
						require.NotEmpty(t, cacheKey, "Chat and Responses both need their resolved SIWC cache seed")
						require.Equal(t, cacheKey, gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
						if carrier == "client_metadata" {
							require.NotEqual(t, seen[0].Connection, seen[1].Connection, "child history must not replace the parent's live WS history")
						} else {
							require.Equal(t, seen[0].Connection, seen[1].Connection)
						}
					}
					for _, request := range seen {
						if chat {
							require.NotContains(t, string(request.Body), "never-forward-this-value")
						}
						require.NotEqual(t, "request-0", gjson.GetBytes(request.Body, "prompt_cache_key").String())
						require.NotEqual(t, "request-1", gjson.GetBytes(request.Body, "prompt_cache_key").String())
					}
				})
			}
		}
	}
}

func TestSessionAffinityIgnoresPerRequestAndModelToolChanges(t *testing.T) {
	for _, chat := range []bool{false, true} {
		t.Run(fmt.Sprintf("chat=%t", chat), func(t *testing.T) {
			first := []byte(`{"model":"gpt-6-astra","input":[{"role":"user","content":"build the same project"}]}`)
			next := []byte(`{"model":"gpt-6.1-sol","tools":[{"type":"function","name":"new_tool"}],"input":[{"role":"user", "content":"build the same project"},{"role":"assistant","content":"ok"},{"role":"user","content":"continue"}]}`)
			if chat {
				first = bytes.ReplaceAll(first, []byte(`"input"`), []byte(`"messages"`))
				next = bytes.ReplaceAll(next, []byte(`"input"`), []byte(`"messages"`))
			}
			headers := http.Header{"Authorization": {"Bearer shared-client-key"}}
			headers.Set("Idempotency-Key", "per-request-one")
			before := resolveRequestSessionIdentity(headers, first)
			headers.Set("Idempotency-Key", "per-request-two")
			after := resolveRequestSessionIdentity(headers, next)
			require.Equal(t, before.affinityID, after.affinityID, "a request ID, model or tool catalog is not a conversation identity")
			require.False(t, before.stableIdentity, "content inference must not become authoritative root ownership")
			require.Empty(t, before.explicitUpstreamID)
			headers.Del("Idempotency-Key")
			require.Equal(t, before.affinityID, ResolveSessionID(headers, next))
			require.NotEqual(t, before.affinityID, ResolveSessionID(headers, bytes.ReplaceAll(next, []byte("same project"), []byte("different project"))))
		})
	}
}
