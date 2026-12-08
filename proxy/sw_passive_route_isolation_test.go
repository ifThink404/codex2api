package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

// Exercises the production passive fallback filter, scheduler and segment
// commit with a persisted SW parent and an eligible native-only alternative.
func TestSWIsolationPassiveFallbackRouteIsolation(t *testing.T) {
	for _, reason := range []string{"paused", "quota", "capacity", "missing"} {
		for _, source := range []string{"agent_created_thread", "thread_title", "guardian_review", "memory_consolidation"} {
			t.Run(reason+"/"+source, func(t *testing.T) {
				enableStickyFallbackTest(t)
				t.Setenv("CODEX_TRANSPORT_MODE", "standard")
				t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
				e, parent, mock, db := siwcMultiRuntime(t)
				accountStore := e.store
				h := newRootlessPassiveModelTestHandler(t)
				h.db = db
				if reason == "paused" {
					atomic.StoreInt32(&parent.DispatchPaused, 1)
				}
				if reason != "missing" {
					h.store.AddAccount(parent)
				}
				e.store = h.store
				h.siwcOnce.Do(func() { h.siwcRuntime = e })
				h.store.SetSchedulerEngine("indexed")
				native := &auth.Account{DBID: 93051, AccountID: accountIdentitySampleAccount, AccessToken: "audit-native-only", Status: auth.StatusReady}
				h.store.AddAccount(native)
				rootKey := sessionAffinityKey(testRootSessionA, 101)
				h.store.BindSessionAffinity(rootKey, parent, "")
				_, err := db.CommitSessionContinuity(t.Context(), hashRiskIdentity(rootKey), database.SessionContinuityRecord{AccountID: parent.ID(), UpstreamMode: "siwc", LastSeen: time.Now()})
				require.NoError(t, err)
				body := []byte(`{"model":"gpt-6-astra","input":[{"role":"user","content":"child task"}]}`)
				c := passiveStickyTestContext(testRootSessionA, testLeafSessionA, source, 0)
				if source == "memory_consolidation" {
					c.Request.Header.Set(codexTurnMetadataHeader, strings.ReplaceAll(c.Request.Header.Get(codexTurnMetadataHeader), `"request_kind":"turn"`, `"request_kind":"memory"`))
				}
				c.Set(ingressRequestBodyContextKey, body)
				h.bindCodexIdentityClaims(c)
				if reason == "quota" {
					h.store.MarkSIWCUsageLimited(parent, time.Now().Add(time.Hour))
				}
				if reason == "capacity" {
					limit := int64(1)
					require.True(t, h.store.ApplyAccountSchedulerOverridePatch(parent.ID(), false, nil, true, &limit, nil))
					owner := responseCacheOwnerForRequest(c, 101)
					for _, session := range []string{testRootSessionA, "other-busy-root"} {
						lease, err := h.store.AcquireSIWCAgent(t.Context(), parent, owner, session, "", "gpt-6-astra")
						require.NoError(t, err)
						defer lease.Close()
					}
				}
				identity := h.resolveRequestSessionIdentityForContext(c, body)
				fallback := relaxedAccountFallbackFromContext(c.Request.Context())
				require.NotNil(t, fallback)
				require.Equal(t, parent.ID(), fallback.ParentAccountID)
				key := capacityAwareSessionAffinityKey(identity, 101)
				require.Nil(t, h.configureSessionModelAffinity(c, identity, key, "gpt-6-astra", "gpt-6-astra", false, body))
				filter := codexRouteAccountFilter(c, nil)
				require.False(t, filter(native), "a SW child cannot select a native account")
				selected, _, _ := h.nextAccountForSessionWithDispatchGuard(key, 101, nil, filter, dispatchPolicyForSIWCRequest(c, "gpt-6-astra", body))
				require.Nil(t, selected)
				require.NotNil(t, h.commitRelaxedAccountFallback(c, native, fallback))
				nativeCalls := 0
				installClaudeBoundaryTransport(t, native, func(req *http.Request) (*http.Response, error) {
					nativeCalls++
					require.Equal(t, "chatgpt.com", req.URL.Host)
					require.Equal(t, "/backend-api/codex/responses", req.URL.Path)
					require.Equal(t, "Bearer audit-native-only", req.Header.Get("Authorization"))
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"output":[]}`)), Request: req}, nil
				})
				resp, err := ExecuteRequest(c.Request.Context(), native, body, identity.affinityID, "", "audit-key", nil, c.Request.Header, false)
				require.Error(t, err)
				require.Nil(t, resp)
				require.Zero(t, nativeCalls)
				// The constraint must still allow a real, separately authorized SW
				// resource, even with a healthy native account in the same pool.
				credentials := &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_isolation", Subject: "alternate-subject", Email: "alternate@example.test", AccessToken: "test-at", RefreshToken: "test-rt", ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
				fields, err := auth.SIWCCredentialFields(credentials)
				require.NoError(t, err)
				_, targetID, _, err := db.SaveNewSIWCAuthorization(t.Context(), &database.SIWCRecord{ID: "alternate-agent", ClientID: credentials.ClientID, Subject: credentials.Subject, Credentials: fields}, 0)
				require.NoError(t, err)
				require.NoError(t, accountStore.LoadAccountByID(t.Context(), targetID))
				alternate := accountStore.FindByID(targetID)
				h.store.AddAccount(alternate)
				selected, _, _ = h.nextAccountForSessionWithDispatchGuard(key, 101, nil, filter, dispatchPolicyForSIWCRequest(c, "gpt-6-astra", body))
				require.Same(t, alternate, selected)
				defer h.store.Release(selected)
				require.Nil(t, h.commitRelaxedAccountFallback(c, selected, fallback))
				resp, err = ExecuteRequest(c.Request.Context(), selected, body, identity.affinityID, "", "audit-key", nil, c.Request.Header, false)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, resp.StatusCode)
				_, err = io.Copy(io.Discard, resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				require.Len(t, mock.snapshot(), 1)
				require.Zero(t, nativeCalls)
				t.Logf("parent_route=siwc parent_native_enabled=%v fallback=%s native_candidate_rejected native_http_calls=%d", *parent.CodexNative, fallback.Reason, nativeCalls)
			})
		}
	}
}

// Both strict and relaxed ingress must keep a proven SW parent's route.
func TestSWIsolationPassiveIngress(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, path := range []string{"/v1/responses", "/v1/responses/compact", "/v1/chat/completions", "/v1/messages"} {
			t.Run(fmt.Sprintf("relaxed=%t%s", enabled, path), func(t *testing.T) {
				h, parent, target, _ := failoverTestSetup(t, false)
				UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
					s.CodexForkAccountFallbackEnabled = enabled
					s.CodexForceWebsocket = false
					return s
				})
				off := false
				parent.UpstreamType, parent.SIWCEnabled, parent.SIWCGranted, parent.CodexNative = auth.UpstreamSIWC, true, true, &off
				atomic.StoreInt32(&parent.DispatchPaused, 1)
				rootKey := sessionAffinityKey("newapi-root-session:"+promptSessionTestFingerprint("relaxed-parent"), 101)
				_, err := h.db.CommitSessionContinuity(t.Context(), hashRiskIdentity(rootKey), database.SessionContinuityRecord{AccountID: parent.ID(), UpstreamMode: "siwc", LastSeen: time.Now()})
				require.NoError(t, err)
				h.store.BindSessionAffinity(rootKey, parent, "")
				old := GetResinConfig()
				t.Cleanup(func() { SetResinConfig(old) })
				var nativeCalls atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					nativeCalls.Add(1)
					require.Contains(t, r.URL.Path, "/chatgpt.com/backend-api/codex/responses")
					require.Equal(t, "Bearer "+target.GetAccessToken(), r.Header.Get("Authorization"))
					response := `{"id":"resp_deep_audit","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}`
					if strings.HasSuffix(r.URL.Path, "/compact") {
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, response)
					} else {
						w.Header().Set("Content-Type", "text/event-stream")
						_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":"+response+"}\n\n")
					}
				}))
				t.Cleanup(server.Close)
				SetResinConfig(&ResinConfig{BaseURL: server.URL, PlatformName: "sw-deep-ingress"})
				body := []byte(`{"model":"gpt-5.6-sol","input":"background task","stream":true}`)
				if path == "/v1/messages" || path == "/v1/chat/completions" {
					body = []byte(`{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"background task"}],"max_tokens":16,"stream":true}`)
				}
				c, w := relaxedTestRequest(t, h, "thread_title", "resolved", body, path)
				switch path {
				case "/v1/responses":
					h.Responses(c)
				case "/v1/responses/compact":
					h.ResponsesCompact(c)
				case "/v1/chat/completions":
					h.ChatCompletions(c)
				case "/v1/messages":
					h.Messages(c)
				}
				require.Zero(t, nativeCalls.Load(), w.Body.String())
				require.GreaterOrEqual(t, w.Code, 400, w.Body.String())
				stored, found, err := h.db.ReadSessionContinuity(t.Context(), hashRiskIdentity(rootKey))
				require.NoError(t, err)
				require.True(t, found)
				require.Equal(t, "siwc", stored.UpstreamMode)
				t.Logf("ingress=%s relaxed=%t parent_route=siwc native_http_calls=%d status=%d", path, enabled, nativeCalls.Load(), w.Code)
			})
		}
	}
}
