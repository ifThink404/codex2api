package proxy

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func accountRoutingTestBody(labels string) []byte {
	return []byte(fmt.Sprintf(`{"model":"gpt-6.1-sol","input":"synthetic request","client_metadata":{"session_id":%q,"thread_id":%q,"window_id":%q,"parent_thread_id":%q%s}}`, testRootSessionA, testLeafSessionA, testLeafSessionA+":0", testRootSessionA, labels))
}

func accountRoutingTestRequest(body []byte) (*gin.Context, *httptest.ResponseRecorder) {
	r := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(r)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	c.Request.Header.Set("User-Agent", "Apifox/1.0.0")
	c.Set(contextAPIKeyID, int64(101))
	return c, r
}

func accountRoutingTestHandler(t *testing.T, route string) (*Handler, *auth.Account) {
	t.Helper()
	h := newRootlessPassiveModelTestHandler(t)
	cfg := h.store.GetPromptFilterConfig()
	cfg.Enabled, cfg.Advanced.NewAPI.Enabled = false, false
	h.store.SetPromptFilterConfig(cfg)
	a := &auth.Account{DBID: 17, AccessToken: "synthetic-token", Status: auth.StatusReady, Models: []string{"gpt-6.1-sol"}}
	switch route {
	case "api":
		a = apiRelayPolicyTestAccount()
		a.Models = []string{"gpt-6.1-sol"}
	case "shared":
		a = &auth.Account{DBID: 17, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, SIWCRegistrationID: "synthetic-registration", SIWCAccessToken: "synthetic-token", SIWCExpiresAt: time.Now().Add(time.Hour), SIWCTransport: "http", Models: []string{"gpt-6.1-sol"}, Status: auth.StatusReady}
	}
	h.store.AddAccount(a)
	return h, a
}

func TestAccountRoutingMissingSourceWaitsBeforeSelection(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexForkAccountFallbackEnabled = true; return s })
	for _, route := range []string{"native", "api", "shared"} {
		for _, scenario := range []string{"bound", "late", "timeout", "canceled"} {
			t.Run(route+"/"+scenario, func(t *testing.T) {
				// The cache's real-time cleanup worker lives outside the virtual clock.
				h, owner := accountRoutingTestHandler(t, route)
				synctest.Test(t, func(t *testing.T) {
					body := accountRoutingTestBody("")
					c, _ := accountRoutingTestRequest(body)
					ctx, cancel := context.WithCancel(c.Request.Context())
					defer cancel()
					c.Request = c.Request.WithContext(ctx)
					identity := h.resolveRequestSessionIdentityForContext(c, body)
					require.Equal(t, accountRoutingRoot, identity.accountRouting())
					require.True(t, identity.requiresRootAccount)
					require.False(t, identity.protectedRelatedLease, "a missing label cannot grant extra concurrency")
					require.False(t, h.passiveInternalModelsAllowed(c), "a parent edge is not a model bypass")
					rootKey := sessionAffinityKey(identity.affinityID, 101)
					beginDispatchSelection(c)
					filter, failure := h.preparePassiveInternalModelRouting(c, "gpt-6.1-sol", identity, capacityAwareSessionAffinityKey(identity, 101), true, nil)
					require.Nil(t, filter)
					require.NotNil(t, failure, "missing admission must never become a negative pool filter")
					require.Equal(t, api.ErrCodeBackgroundRootUnavailable, failure.Code)
					if scenario == "bound" {
						h.store.BindSessionAffinity(rootKey, owner, "")
					}
					started := time.Now()
					result := make(chan *api.APIError, 1)
					go func() { result <- h.waitForBackgroundRootWithFallback(c, &identity, body) }()
					synctest.Wait()
					if scenario == "late" || scenario == "canceled" {
						select {
						case <-result:
							t.Fatal("child skipped its root wait")
						default:
						}
						time.Sleep(250 * time.Millisecond)
						if scenario == "late" {
							// Another caller's binding cannot satisfy this wait.
							h.store.BindSessionAffinity(sessionAffinityKey(identity.affinityID, 102), owner, "")
							synctest.Wait()
							select {
							case <-result:
								t.Fatal("child borrowed another API key's root")
							default:
							}
							h.store.BindSessionAffinity(rootKey, owner, "")
						} else {
							cancel()
						}
					}
					failure = <-result
					require.Nil(t, relaxedAccountFallbackFromContext(c.Request.Context()), "missing labels cannot authorize fallback")
					if scenario == "timeout" || scenario == "canceled" {
						require.NotNil(t, failure)
						if scenario == "timeout" {
							require.Equal(t, api.ErrCodeRootAccountWaitTimeout, failure.Code)
							require.Equal(t, 60*time.Second, time.Since(started))
						} else {
							require.Equal(t, "canceled", usageRequestDiagnosticState(c).RootAccountWait)
							require.Equal(t, 250*time.Millisecond, time.Since(started))
						}
						return
					}
					require.Nil(t, failure)
					filter, failure = h.preparePassiveInternalModelRouting(c, "gpt-6.1-sol", identity, capacityAwareSessionAffinityKey(identity, 101), true, accountFilterForResponsesModelWithOriginal("gpt-6.1-sol", "gpt-6.1-sol", true))
					require.Nil(t, failure)
					require.True(t, filter(owner), "owner published after classification must be visible")
					require.False(t, filter(&auth.Account{DBID: owner.ID() + 1, Models: owner.Models}))
					require.Nil(t, ValidateBackgroundAccountMatch(c.Request.Context(), owner))
					wrongModel, failure := h.preparePassiveInternalModelRouting(c, "unlisted-model", identity, capacityAwareSessionAffinityKey(identity, 101), true, func(*auth.Account) bool { return false })
					require.Nil(t, failure)
					require.False(t, wrongModel(owner), "dependency must not bypass model authorization")
					d := usageRequestDiagnosticState(c).Resolved
					require.Equal(t, "follow_root", d.AccountRouting)
					require.Equal(t, "missing", d.ThreadSourceStatus)
					// A validated owner snapshot still cannot survive owner replacement.
					other := &auth.Account{DBID: owner.ID() + 1, AccessToken: "other", Status: auth.StatusReady}
					h.store.AddAccount(other)
					h.store.UnbindSessionAffinity(rootKey, owner.ID())
					h.store.BindSessionAffinity(rootKey, other, "")
					require.Error(t, ValidateBackgroundAccountMatch(c.Request.Context(), owner))
				})
			})
		}
	}
}

func TestAccountRoutingKeepsOrdinaryAndUserForkIndependent(t *testing.T) {
	for _, route := range []string{"native", "api", "shared"} {
		for _, scenario := range []string{"ordinary", "opaque_window", "self_root", "user_fork"} {
			t.Run(route+"/"+scenario, func(t *testing.T) {
				h, owner := accountRoutingTestHandler(t, route)
				body := accountRoutingTestBody(`,"thread_source":"user","request_kind":"turn"`)
				if scenario == "ordinary" {
					body = []byte(`{"model":"gpt-6.1-sol","input":"ordinary SDK request"}`)
				} else if scenario == "opaque_window" {
					body = []byte(`{"model":"gpt-6.1-sol","input":"ordinary SDK request","client_metadata":{"x-codex-window-id":"w-1","x-codex-installation-id":"i-1"}}`)
				} else if scenario == "self_root" {
					body = []byte(fmt.Sprintf(`{"model":"gpt-6.1-sol","input":"ordinary root","client_metadata":{"session_id":%q,"thread_id":%q,"window_id":%q}}`, testRootSessionA, testRootSessionA, testRootSessionA+":0"))
				}
				c, _ := accountRoutingTestRequest(body)
				identity := h.resolveRequestSessionIdentityForContext(c, body)
				require.Equal(t, accountRoutingIndependent, identity.accountRouting())
				require.False(t, identity.requiresRootAccount)
				require.Nil(t, h.waitForBackgroundRootWithFallback(c, &identity, body))
				filter, failure := h.preparePassiveInternalModelRouting(c, "gpt-6.1-sol", identity, capacityAwareSessionAffinityKey(identity, 101), true, func(*auth.Account) bool { return true })
				require.Nil(t, failure)
				require.True(t, filter(owner))
				require.Nil(t, backgroundAccountMatchFromContext(c.Request.Context()))
				require.Empty(t, usageRequestDiagnosticState(c).Resolved.AccountRouting, "ordinary logs should not grow")
			})
		}
	}
}

func TestAccountRoutingSignedClassificationKeepsDependencyEvidence(t *testing.T) {
	for _, version := range []int{0, 1} {
		for _, scenario := range []string{"missing", "conflict", "signed_user_override"} {
			t.Run(fmt.Sprintf("v%d/%s", version, scenario), func(t *testing.T) {
				h := newRootlessPassiveModelTestHandler(t)
				body := accountRoutingTestBody("")
				if scenario != "missing" {
					body = accountRoutingTestBody(`,"thread_source":"user","x-codex-turn-metadata":{"thread_source":"memory_consolidation"}`)
				}
				meta := newAPIPolicyMeta{}
				if version == 1 {
					meta.RootSessionVersion = 1
					meta.RootSessionState = newAPIPolicyRootSessionResolved
					meta.RootSessionRelation = newAPIPolicyRootSessionRelationRelated
					meta.RootSessionFingerprint = newAPIRootSessionFingerprint("test-platform", "42", testRootSessionA)
				}
				if scenario == "signed_user_override" {
					meta.ThreadSource = "user"
				}
				c, _ := signedRootlessPassiveModelContext(t, http.MethodPost, "/v1/responses", body, meta)
				h.primeNewAPIPolicyContext(c, body)
				identity := h.resolveRequestSessionIdentityForContext(c, body)
				switch scenario {
				case "missing":
					require.Equal(t, accountRoutingRoot, identity.accountRouting())
					require.False(t, h.passiveInternalModelsAllowed(c))
				case "conflict":
					require.Equal(t, accountRoutingConflict, identity.accountRouting())
				case "signed_user_override":
					require.Equal(t, accountRoutingIndependent, identity.accountRouting())
					require.True(t, identity.ownsRootBinding, "an explicit signed classification is authoritative")
				}
			})
		}
	}
}

func TestAccountRoutingConflictsAndMissingOwnerStopAtIngress(t *testing.T) {
	for _, endpoint := range []string{"responses", "responses/compact", "chat/completions", "messages"} {
		for _, scenario := range []string{"missing", "thread_source", "request_kind", "subagent_kind"} {
			t.Run(endpoint+"/"+scenario, func(t *testing.T) {
				h, _ := accountRoutingTestHandler(t, "api")
				synctest.Test(t, func(t *testing.T) {
					body := accountRoutingTestBody("")
					if scenario != "missing" {
						body = accountRoutingTestBody(fmt.Sprintf(`,%q:"first","x-codex-turn-metadata":{%q:"second"}`, scenario, scenario))
					}
					if endpoint == "chat/completions" || endpoint == "messages" {
						body, _ = sjson.SetBytes(body, "messages", []map[string]string{{"role": "user", "content": "synthetic request"}})
						body, _ = sjson.SetBytes(body, "max_tokens", 64)
					}
					c, recorder := accountRoutingTestRequest(body)
					c.Request.URL.Path = "/v1/" + endpoint
					// Root waits run on virtual time; no real 60-second connection is needed.
					started := time.Now()
					switch endpoint {
					case "responses":
						h.Responses(c)
					case "responses/compact":
						h.ResponsesCompact(c)
					case "chat/completions":
						h.ChatCompletions(c)
					case "messages":
						h.Messages(c)
					}
					require.Equal(t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
					if scenario == "missing" {
						require.Equal(t, 60*time.Second, time.Since(started), "only the existing root wait budget may be spent")
					} else {
						require.Zero(t, time.Since(started), "conflicts must not enter a wait")
					}
					wantCode := "codex_session_identity_conflict"
					if scenario == "missing" {
						wantCode = string(api.ErrCodeRootAccountWaitTimeout)
					}
					require.Equal(t, wantCode, gjson.GetBytes(recorder.Body.Bytes(), "error.code").String(), recorder.Body.String())
					require.Nil(t, backgroundAccountMatchFromContext(c.Request.Context()))
					require.Empty(t, selectionTraceForRequest(c).Snapshot().Reasons, "rejected metadata must never scan the account pool")
				})
			})
		}
	}
}

func TestAccountRoutingWebSocketConflictDoesNotDispatch(t *testing.T) {
	h, _, _, mock := siwcTestHandler(t)
	router := gin.New()
	router.GET("/v1/responses", func(c *gin.Context) { c.Set(contextAPIKeyID, int64(7)); h.ResponsesWebSocket(c) })
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
	require.NoError(t, err)
	defer conn.Close()
	body := accountRoutingTestBody(`,"thread_source":"user","x-codex-turn-metadata":{"thread_source":"memory_consolidation"}`)
	body, _ = sjson.SetBytes(body, "type", "response.create")
	require.NoError(t, conn.WriteMessage(websocket.TextMessage, body))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, data, err := conn.ReadMessage()
	require.NoError(t, err)
	require.Equal(t, "error", gjson.GetBytes(data, "type").String(), string(data))
	require.Equal(t, "codex_session_identity_conflict", gjson.GetBytes(data, "error.code").String(), string(data))
	require.Empty(t, mock.snapshot(), "invalid metadata cannot reach upstream")
}

func TestAccountRoutingBoundMissingSourceCompletesHTTPAndWebSocket(t *testing.T) {
	for _, transport := range []string{"http", "websocket"} {
		t.Run(transport, func(t *testing.T) {
			h, _, owner, mock := siwcTestHandler(t)
			h.store.BindSessionAffinity(sessionAffinityKey(testRootSessionA, 7), owner, "")
			body := accountRoutingTestBody("")
			body, _ = sjson.SetBytes(body, "model", owner.Models[0])
			if transport == "http" {
				owner.SIWCTransport = "http"
				body, _ = sjson.SetBytes(body, "stream", true)
				c, recorder := accountRoutingTestRequest(body)
				c.Set(contextAPIKeyID, int64(7))
				h.Responses(c)
				require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
				require.Contains(t, recorder.Body.String(), `"type":"response.completed"`)
				require.Equal(t, owner.ID(), usageRequestDiagnosticState(c).RootAccountID)
			} else {
				router := gin.New()
				router.GET("/v1/responses", func(c *gin.Context) { c.Set(contextAPIKeyID, int64(7)); h.ResponsesWebSocket(c) })
				server := httptest.NewServer(router)
				t.Cleanup(server.Close)
				conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
				require.NoError(t, err)
				defer conn.Close()
				body, _ = sjson.SetBytes(body, "type", "response.create")
				require.NoError(t, conn.WriteMessage(websocket.TextMessage, body))
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
				for {
					_, event, err := conn.ReadMessage()
					require.NoError(t, err)
					require.NotEqual(t, "error", gjson.GetBytes(event, "type").String(), string(event))
					if gjson.GetBytes(event, "type").String() == "response.completed" {
						break
					}
				}
			}
			require.Len(t, mock.snapshot(), 1, "request should execute exactly once using the admitted owner")
		})
	}
}

func TestAccountRoutingServiceErrorsPreserveDecision(t *testing.T) {
	h := newWindowAuthorizationHandler(t)
	cfg := h.store.GetPromptFilterConfig()
	cfg.Enabled = false
	h.store.SetPromptFilterConfig(cfg)
	a := apiRelayPolicyTestAccount()
	a.Models = []string{"gpt-6.1-sol"}
	h.store.AddAccount(a)
	router := gin.New()
	router.Use(h.ServiceErrorMiddleware())
	router.POST("/v1/responses", func(c *gin.Context) { c.Set(contextAPIKeyID, int64(101)); h.Responses(c) })
	for _, scenario := range []string{"missing", "conflict"} {
		body := accountRoutingTestBody("")
		if scenario == "conflict" {
			body = accountRoutingTestBody(`,"thread_source":"user","x-codex-turn-metadata":{"thread_source":"memory_consolidation"}`)
		}
		remaining := int64(0)
		meta := newAPIPolicyMeta{
			RootSessionVersion: 1, RootSessionState: newAPIPolicyRootSessionResolved,
			RootSessionRelation:    newAPIPolicyRootSessionRelationRelated,
			RootSessionFingerprint: newAPIRootSessionFingerprint("test-platform", "42", testRootSessionA), RootAccountWaitMillis: &remaining,
		}
		c, recorder := signedRootlessPassiveModelContext(t, http.MethodPost, "/v1/responses", body, meta)
		router.ServeHTTP(recorder, c.Request)
		require.Equal(t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
	}
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 2)
	for _, event := range page.Items {
		require.Empty(t, event.DispatchSelection, "preflight errors must not collect pool scan counts")
		if event.Code == "codex_session_identity_conflict" {
			require.Equal(t, "metadata_conflict", event.AccountRouting)
			require.Equal(t, "conflict", event.ThreadSourceStatus)
			require.Equal(t, "thread_source_mismatch", event.ClientInfo["session_identity.conflict_reason"])
			require.NotEmpty(t, event.ClientInfo["session_identity.client_metadata.session_id.hash"])
		} else {
			require.Equal(t, string(api.ErrCodeRootAccountWaitTimeout), event.Code)
			require.Equal(t, "follow_root", event.AccountRouting)
			require.Equal(t, "missing", event.ThreadSourceStatus)
			require.Equal(t, "timeout", event.RootAccountWait)
		}
	}
}

func BenchmarkAccountRoutingDecision(b *testing.B) {
	for _, sample := range []struct {
		name     string
		identity requestSessionIdentity
		want     requestAccountRouting
	}{
		{"ordinary", requestSessionIdentity{affinityID: "root", stableIdentity: true}, accountRoutingIndependent},
		{"child_without_source", requestSessionIdentity{affinityID: "root", stableIdentity: true, relatedToRoot: true}, accountRoutingRoot},
		{"user_fork", requestSessionIdentity{affinityID: "root", stableIdentity: true, relatedToRoot: true, ownsRootBinding: true}, accountRoutingIndependent},
	} {
		b.Run(sample.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if got := sample.identity.accountRouting(); got != sample.want {
					b.Fatal(got)
				}
			}
		})
	}
}

func BenchmarkAccountRoutingFilterAdmission(b *testing.B) {
	h := newPromptGuardTestHandler(promptGuardTestConfig())
	defer h.store.Stop()
	defer h.cache.Close()
	c, _ := accountRoutingTestRequest([]byte(`{"model":"gpt-6.1-sol","input":"ordinary request"}`))
	beginDispatchSelection(c)
	identity := requestSessionIdentity{affinityID: "root", stableIdentity: true}
	base := func(*auth.Account) bool { return true }
	candidate := &auth.Account{DBID: 17, AccessToken: "synthetic-token", Status: auth.StatusReady, Models: []string{"gpt-6.1-sol"}}
	for _, guarded := range []bool{false, true} {
		b.Run(fmt.Sprintf("guarded=%t", guarded), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var filter auth.AccountFilter
				if guarded {
					var failure *api.APIError
					filter, failure = h.preparePassiveInternalModelRouting(c, "gpt-6.1-sol", identity, "root", true, base)
					if failure != nil {
						b.Fatal(failure)
					}
				} else {
					filter = h.applyPassiveInternalModelRouting(c, "gpt-6.1-sol", identity, "root", true, base)
				}
				if !filter(candidate) {
					b.Fatal("ordinary candidate rejected")
				}
			}
		})
	}
}
