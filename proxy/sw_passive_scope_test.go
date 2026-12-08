package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

func TestSWIsolationImmediateParentRoute(t *testing.T) {
	enableStickyFallbackTest(t)
	for _, signed := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct", true: "signed"}[signed], func(t *testing.T) {
			h := newWindowAuthorizationHandler(t)
			native := &auth.Account{DBID: 48, AccessToken: "local-native", Status: auth.StatusReady}
			h.store.AddAccount(native)
			body := []byte(`{"model":"gpt-6-astra","input":"child task"}`)
			parent := testRootSessionA
			c := passiveStickyTestContext(testLeafSessionA, testLeafSessionA, "agent_created_thread", 0)
			c.Request.Header.Set("X-Codex-Parent-Thread-Id", parent)
			if signed {
				meta := newAPIPolicyMeta{RootSessionVersion: 1, RootSessionState: newAPIPolicyRootSessionResolved,
					RootSessionRelation: newAPIPolicyRootSessionRelationRelated, ThreadSource: "agent_created_thread", RequestKind: "turn",
					RootSessionFingerprint: newAPIRootSessionFingerprint("test-platform", "42", testLeafSessionA), PassiveFeature: newAPIPassiveFeatureRelatedInternal}
				signedRequest, _ := signedRootlessPassiveModelContext(t, http.MethodPost, "/v1/responses", body, meta)
				for name, values := range c.Request.Header {
					signedRequest.Request.Header[name] = values
				}
				c = signedRequest
				h.primeNewAPIPolicyContext(c, body)
				fp := newAPIRootSessionFingerprint("test-platform", "42", parent)
				parent = "newapi-root-session:" + fp
			}
			// Only the parent's persisted route remains. A missing account
			// must not allow the healthy native account to serve its child.
			key := sessionAffinityKey(parent, requestAPIKeyID(c))
			_, err := h.db.CommitSessionContinuity(t.Context(), hashRiskIdentity(key), database.SessionContinuityRecord{
				AccountID: 47, UpstreamMode: "siwc", LastSeen: time.Now(),
			})
			require.NoError(t, err)
			h.resolveRequestSessionIdentityForContext(c, body)
			fallback := relaxedAccountFallbackFromContext(c.Request.Context())
			require.NotNil(t, fallback)
			require.EqualValues(t, 47, fallback.ParentAccountID)
			require.Equal(t, "siwc", fallback.RequiredRoute)
			_, err = PrepareCodexNativeExecution(c.Request.Context(), native, "gpt-6-astra")
			require.Error(t, err)
		})
	}
}

func TestSWIsolationUnownedAlphaSearch(t *testing.T) {
	h, _, _, swUpstream := siwcTestHandler(t)
	swUpstream.output = json.RawMessage(siwcSearchTestOutput)
	var nativeCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nativeCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"output":"ok","results":[]}`)
	}))
	t.Cleanup(server.Close)
	old := codexAlphaSearchURLForTest
	codexAlphaSearchURLForTest = server.URL
	t.Cleanup(func() { codexAlphaSearchURLForTest = old })
	native := &auth.Account{DBID: 93052, AccountID: accountIdentitySampleAccount, AccessToken: "local-native", Status: auth.StatusReady}
	native.SetSchedulerPriority(100)
	h.store.AddAccount(native)
	c, w := siwcSearchTestContext(siwcSearchTestBody)
	h.CodexAlphaSearchHandler(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Zero(t, nativeCalls.Load())
	require.Len(t, swUpstream.snapshot(), 1)

	c, w = siwcSearchTestContext(siwcSearchTestBody)
	c.Request.Header.Set("Session-Id", testRootSessionA)
	h.store.BindSessionAffinity(sessionAffinityKey(testRootSessionA, requestAPIKeyID(c)), native, "")
	h.CodexAlphaSearchHandler(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.EqualValues(t, 1, nativeCalls.Load())
	require.Len(t, swUpstream.snapshot(), 1)
}

func TestSWIsolationUnownedPassiveDispatch(t *testing.T) {
	for _, tc := range []struct {
		name       string
		groups     []int64
		relaxed    bool
		pauseSW    bool
		wantStatus int
		wantNative int32
		wantSW     int
	}{
		{"healthy_mixed", []int64{61, 62}, true, false, 200, 0, 1},
		{"paused_mixed", []int64{61, 62}, true, true, 503, 0, 0},
		{"native_group", []int64{62}, true, false, 200, 1, 0},
		{"strict_mixed", []int64{61, 62}, false, false, 400, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := CurrentRuntimeSettings()
			t.Cleanup(func() { ApplyRuntimeSettings(old) })
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
				s.CodexForkAccountFallbackEnabled = tc.relaxed
				s.CodexForceWebsocket = false
				return s
			})
			h := newWindowAuthorizationHandler(t)
			keyID, err := h.db.InsertAPIKeyWithOptions(t.Context(), database.APIKeyInput{Name: "passive-test", Key: "local-test", AllowedGroupIDs: tc.groups})
			require.NoError(t, err)
			binding, ok := h.store.GetPromptFilterNewAPIBinding(101)
			require.True(t, ok)
			binding.APIKeyID = keyID
			h.store.UpsertPromptFilterNewAPIBinding(binding)

			swExecutor, sw, upstream := siwcTestRuntime(t)
			swExecutor.compactionCodec = h.db
			h.siwcOnce.Do(func() { h.siwcRuntime = swExecutor })
			sw.SIWCTransport = "http"
			if tc.pauseSW {
				atomic.StoreInt32(&sw.DispatchPaused, 1)
			}
			var nativeCalls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				nativeCalls.Add(1)
				stickyFailureSuccess(w)
			}))
			t.Cleanup(server.Close)
			native := &auth.Account{DBID: 93051, AccountID: accountIdentitySampleAccount, BaseURL: server.URL, APIKey: "local-native", Models: []string{"gpt-6-astra"}}
			useCodexHTTPTestAccounts(t, native)
			native.SetSchedulerPriority(100)
			h.store.AddAccounts([]*auth.Account{sw, native})
			require.True(t, h.store.ApplyAccountGroups(sw.ID(), []int64{61}))
			require.True(t, h.store.ApplyAccountGroups(native.ID(), []int64{62}))
			h.store.SetAPIKeyAllowedGroups(keyID, tc.groups)
			h.store.SetMaxRetries(0)
			h.store.SetMaxRateLimitRetries(0)

			body := []byte(`{"model":"gpt-6-astra","input":"background task"}`)
			meta := newAPIPolicyMeta{RootSessionVersion: 1, RootSessionState: newAPIPolicyRootSessionResolved,
				RootSessionRelation: newAPIPolicyRootSessionRelationRoot, RootSessionFingerprint: promptSessionTestFingerprint(t.Name()),
				ThreadSource: "agent_created_thread", RequestKind: "turn", SessionAccounting: newAPISessionAccountingBypass, PassiveFeature: newAPIPassiveFeatureIndependent}
			c, w := signedRootlessPassiveModelContext(t, http.MethodPost, "/v1/responses", body, meta)
			c.Set(contextAPIKeyID, keyID)
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: keyID, AllowedGroupIDs: tc.groups})
			h.Responses(c)
			require.True(t, passiveInternalRequestAuthorized(c))
			require.Equal(t, tc.wantStatus, w.Code, w.Body.String())
			require.Equal(t, tc.wantNative, nativeCalls.Load())
			require.Len(t, upstream.snapshot(), tc.wantSW)
			t.Run("websocket", func(t *testing.T) {
				original := WebsocketExecuteFunc
				t.Cleanup(func() { WebsocketExecuteFunc = original })
				WebsocketExecuteFunc = func(context.Context, *auth.Account, []byte, string, string, string, *DeviceProfileConfig, http.Header, string) (*http.Response, error) {
					nativeCalls.Add(1)
					w := httptest.NewRecorder()
					stickyFailureSuccess(w)
					return w.Result(), nil
				}
				router := gin.New()
				done := make(chan struct{})
				router.GET("/v1/responses", func(c *gin.Context) {
					defer close(done)
					c.Set(contextAPIKeyID, keyID)
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: keyID, AllowedGroupIDs: tc.groups})
					h.ResponsesWebSocket(c)
				})
				ingress := httptest.NewServer(router)
				defer ingress.Close()
				meta.RootSessionFingerprint = promptSessionTestFingerprint(t.Name())
				handshake, _ := signedRootlessPassiveModelContext(t, http.MethodGet, "/v1/responses", nil, meta)
				conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ingress.URL, "http")+"/v1/responses", handshake.Request.Header)
				require.NoError(t, err)
				defer func() { conn.Close(); <-done }()
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
				require.NoError(t, conn.WriteJSON(map[string]string{"type": "response.create", "model": "gpt-6-astra", "input": "background task"}))
				for {
					var frame struct{ Type string }
					require.NoError(t, conn.ReadJSON(&frame))
					if frame.Type == "response.completed" || frame.Type == "error" || frame.Type == "response.failed" {
						require.Equal(t, tc.wantStatus == http.StatusOK, frame.Type == "response.completed")
						break
					}
				}
				require.Equal(t, 2*tc.wantNative, nativeCalls.Load())
				require.Len(t, upstream.snapshot(), 2*tc.wantSW)
			})
		})
	}
}
