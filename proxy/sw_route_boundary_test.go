package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSWIsolationConcurrentGrantRefreshCannotOpenNative(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	account := &auth.Account{DBID: 94012, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, AccessToken: "test-native", CodexNative: new(true)}
	var nativeCalls, unexpectedSuccess atomic.Int32
	installClaudeBoundaryTransport(t, account, func(r *http.Request) (*http.Response, error) {
		nativeCalls.Add(1)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"output":[]}`)), Request: r}, nil
	})
	var workers sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		workers.Go(func() {
			for i := 0; i < 64; i++ {
				account.Mu().Lock()
				account.SIWCGranted = i%2 == 0
				account.Mu().Unlock()
				response, err := ExecuteRequest(t.Context(), account, []byte(`{"model":"gpt-6-astra","input":"test"}`), "", "", "test", nil, nil, false)
				if err == nil {
					unexpectedSuccess.Add(1)
				}
				if response != nil && response.Body != nil {
					_ = response.Body.Close()
				}
			}
		})
	}
	workers.Wait()
	require.Zero(t, unexpectedSuccess.Load(), "SW calls without an authorization scope must fail")
	require.Zero(t, nativeCalls.Load(), "grant refresh cannot grant native permission")
}

func TestSWIsolationInternalAnalysisKeepsExplicitRoute(t *testing.T) {
	h, _, _, mock := siwcTestHandler(t)
	native := &auth.Account{DBID: 94013, AccessToken: "test-native", AccountID: accountIdentitySampleAccount, Status: auth.StatusReady}
	h.store.AddAccount(native)
	ctx, err := WithCodexInferenceRoute(t.Context(), "siwc")
	require.NoError(t, err)
	status, response := h.ExecuteInternalResponseForAPIKey(WithManualModelRequest(ctx), []byte(`{"model":"gpt-6-astra","input":"test internal analysis"}`), &database.APIKeyRow{ID: 7}, "isolation_test")
	require.Equal(t, http.StatusOK, status, string(response))
	require.Len(t, mock.snapshot(), 1)
	for _, route := range []string{"native", "bps", "siwc"} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		ctx, err = WithCodexInferenceRoute(t.Context(), route)
		require.NoError(t, err)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil).WithContext(ctx)
		filter := codexRouteAccountFilter(c, nil)
		for _, candidate := range []struct {
			route   string
			account *auth.Account
		}{
			{"native", native},
			{"bps", &auth.Account{DBID: 94014, CodexBPS: true, AccessToken: "test-bps"}},
			{"siwc", &auth.Account{DBID: 94015, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, CodexNative: new(true), AccessToken: "quota-token"}},
			{"relay", &auth.Account{DBID: 94016, UpstreamType: auth.UpstreamOpenAIResponses, BaseURL: "https://relay.example.test", APIKey: "test-relay"}},
		} {
			require.Equal(t, candidate.route == route, filter(candidate.account), "required=%s candidate=%s", route, candidate.route)
		}
	}
}

func TestSWIsolationRequiredRouteSurvivesRestart(t *testing.T) {
	ctx, err := WithCodexInferenceRoute(t.Context(), "siwc")
	require.NoError(t, err)
	ctx = context.WithValue(ctx, codexRouteFloorKey{}, "bps")
	ctx = context.WithValue(ctx, sessionOutboundEpochContextKey{}, &sessionOutboundEpoch{record: database.SessionContinuityRecord{AccountID: 1, UpstreamMode: "siwc", OutboundWindowReset: true, LossyContextRestart: true}})
	require.Equal(t, "siwc", codexRouteFloor(ctx))
	ctx = context.WithValue(ctx, sessionOutboundEpochContextKey{}, (*sessionOutboundEpoch)(nil))
	require.Equal(t, "siwc", codexRouteFloor(ctx))
	_, err = WithCodexInferenceRoute(ctx, "native")
	require.Error(t, err)
	account := &auth.Account{DBID: 2, AccessToken: "test-native", Status: auth.StatusReady}
	_, _, err = beginCodexExecution(ctx, account, "gpt-6-astra")
	require.Error(t, err)
	_, err = PrepareCodexNativeExecution(ctx, account, "gpt-6-astra")
	require.Error(t, err)
	_, err = ForwardCodexAlphaSearch(ctx, account, "", []byte(`{"model":"gpt-6-astra","input":"search"}`), nil, nil, "")
	require.Error(t, err)
}

func TestSWIsolationSendAdmissionAndExplicitManagementOverride(t *testing.T) {
	account := &auth.Account{DBID: 1, AccessToken: "test-native", Status: auth.StatusReady}
	body := []byte(`{"model":"gpt-6-astra","input":"test"}`)
	ctx, mode, err := beginCodexExecution(t.Context(), account, "gpt-6-astra")
	require.NoError(t, err)
	require.Equal(t, "native", mode)
	require.NoError(t, ValidateCodexNativeRoute(ctx, account, body))
	account.UpstreamType, account.SIWCEnabled = auth.UpstreamSIWC, true
	account.CodexNative = new(true)
	require.Error(t, ValidateCodexNativeRoute(ctx, account, body), "a configuration change before send cancels native admission")
	require.Error(t, ValidateCodexNativeRoute(ctx, &auth.Account{DBID: 2, AccessToken: "other"}, body), "a decision cannot be transferred to another account")
	manual, err := WithCodexTestMode(t.Context(), "codex")
	require.NoError(t, err)
	manual, err = PrepareCodexNativeExecution(manual, account, "gpt-6-astra")
	require.NoError(t, err)
	require.NoError(t, ValidateCodexNativeRoute(manual, account, body))
}

func TestSWIsolationAdministratorModeMigration(t *testing.T) {
	for _, mode := range []string{"native", "bps"} {
		t.Run(mode, func(t *testing.T) {
			h, owner, _, key := failoverTestSetup(t, true)
			owner.UpstreamType, owner.SIWCEnabled = auth.UpstreamSIWC, false
			owner.CodexNative, owner.CodexBPS = new(mode == "native"), mode == "bps"
			key += "-sw-migration"
			h.store.BindSessionAffinity(key, owner, "")
			before := database.SessionContinuityRecord{AccountID: owner.ID(), UpstreamMode: "siwc", ThreadID: continuityTestThread, NumberKnown: true, LastSeen: time.Now()}
			_, err := h.db.CommitSessionContinuity(t.Context(), hashRiskIdentity(key), before)
			require.NoError(t, err)
			c, body := failoverTestRequest(t, h)
			body, err = sjson.SetRawBytes(body, "input", []byte(`[{"type":"compaction","encrypted_content":"old-sw-compaction"},{"type":"reasoning","encrypted_content":"old-sw-reasoning"},{"role":"user","content":"keep this task"}]`))
			require.NoError(t, err)
			c.Set(ingressRequestBodyContextKey, body)
			require.Nil(t, h.configureSessionModelAffinity(c, requestSessionIdentity{stableIdentity: true}, key, "gpt-5.6-sol", "gpt-5.6-sol", false, body))
			selected, _, handled := h.takeSessionAccountFailover(c.Request.Context(), key, 0, nil, codexRouteAccountFilter(c, nil), auth.DispatchPolicyStandard)
			require.True(t, handled)
			if selected == nil {
				plan, _ := c.Request.Context().Value(sessionAccountFailoverContextKey{}).(*sessionAccountFailoverPlan)
				diagnostic, _ := json.Marshal(plan.Diagnostic)
				t.Fatalf("migration blocked: %s", diagnostic)
			}
			require.Same(t, owner, selected, "an explicit mode change keeps the same account")
			defer h.store.Release(selected)
			after, found, err := h.db.ReadSessionContinuity(t.Context(), hashRiskIdentity(key))
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, mode, after.UpstreamMode)
			require.Greater(t, after.FailoverCount, before.FailoverCount)
			require.True(t, after.OutboundWindowReset)
			require.False(t, after.PreserveRestartInput)
			clean, _, err := PrepareSessionRestartOutbound(c.Request.Context(), selected, body, c.Request.Header)
			require.NoError(t, err)
			require.NotContains(t, string(clean), "old-sw-")
			require.Contains(t, string(clean), "keep this task")
			_, actual, err := beginCodexExecution(c.Request.Context(), selected, "gpt-5.6-sol")
			require.NoError(t, err)
			require.Equal(t, mode, actual)
		})
	}
}

func TestSWIsolationPassiveWebSocketIngress(t *testing.T) {
	for _, relaxed := range []bool{false, true} {
		t.Run(map[bool]string{false: "strict", true: "relaxed"}[relaxed], func(t *testing.T) {
			h, parent, native, _ := failoverTestSetup(t, false)
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexForkAccountFallbackEnabled = relaxed; return s })
			parent.UpstreamType, parent.SIWCEnabled, parent.SIWCGranted, parent.CodexNative = auth.UpstreamSIWC, true, true, new(false)
			atomic.StoreInt32(&parent.DispatchPaused, 1)
			root := promptSessionTestFingerprint(t.Name())
			key := sessionAffinityKey("newapi-root-session:"+root, 101)
			h.store.BindSessionAffinity(key, parent, "")
			_, err := h.db.CommitSessionContinuity(t.Context(), hashRiskIdentity(key), database.SessionContinuityRecord{AccountID: parent.ID(), UpstreamMode: "siwc", LastSeen: time.Now()})
			require.NoError(t, err)
			var nativeCalls atomic.Int32
			previous := WebsocketExecuteFunc
			t.Cleanup(func() { WebsocketExecuteFunc = previous })
			WebsocketExecuteFunc = func(context.Context, *auth.Account, []byte, string, string, string, *DeviceProfileConfig, http.Header, string) (*http.Response, error) {
				nativeCalls.Add(1)
				return nil, ErrInternalError("unexpected native call", nil)
			}
			installClaudeBoundaryTransport(t, native, func(r *http.Request) (*http.Response, error) {
				nativeCalls.Add(1)
				return &http.Response{StatusCode: 400, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":{"message":"unexpected native call"}}`)), Request: r}, nil
			})
			router := gin.New()
			router.GET("/v1/responses", func(c *gin.Context) { c.Set(contextAPIKeyID, int64(101)); h.ResponsesWebSocket(c) })
			server := httptest.NewServer(router)
			defer server.Close()
			c, _ := signedRootlessPassiveModelContext(t, http.MethodGet, "/v1/responses", nil, newAPIPolicyMeta{RootSessionVersion: 1, RootSessionState: newAPIPolicyRootSessionResolved, ThreadSource: "thread_title", RootSessionRelation: newAPIPolicyRootSessionRelationRelated, RootSessionFingerprint: root})
			conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", c.Request.Header)
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"gpt-5.6-sol","input":"child task"}`)))
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
			_, payload, err := conn.ReadMessage()
			require.NoError(t, err)
			require.Equal(t, "error", gjson.GetBytes(payload, "type").String(), string(payload))
			require.NotContains(t, strings.ToLower(string(payload)), "siwc")
			require.Zero(t, nativeCalls.Load())
		})
	}
}
