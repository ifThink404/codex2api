package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type siwcTestErrorReader struct{}

func TestSIWCBatchHTTPResultsRetainAccountErrorDetails(t *testing.T) {
	for _, code := range []int{401, 403, 429, 500} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			h, _, id := siwcAccountRowsFixture(t)
			a := h.store.FindByID(id)
			calls := 0
			h.executeSIWCTest = func(context.Context, *auth.Account, []byte, string) (*http.Response, error) {
				calls++
				body, err := json.Marshal(map[string]any{"error": map[string]string{"code": "account_test_rejected", "message": "specific upstream reason: " + a.SIWCAccessToken}})
				require.NoError(t, err)
				return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
			}
			ctx, err := proxy.WithCodexTestMode(t.Context(), "siwc")
			require.NoError(t, err)
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/accounts/batch-test?stream=true", nil).WithContext(ctx)
			h.streamBatchTest(c, []*auth.Account{a}, 0, h.runSingleBatchTest)
			var result *batchOperationEvent
			for _, line := range strings.Split(w.Body.String(), "\n") {
				if !strings.HasPrefix(line, "data: ") {
					continue
				}
				var event batchOperationEvent
				require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event))
				if event.Type == "progress" {
					result = &event
				}
			}
			require.NotNil(t, result)
			require.Equal(t, id, result.AccountID)
			require.Equal(t, "same@example.test", result.AccountEmail)
			require.Equal(t, code, result.HTTPStatus)
			require.Equal(t, "http", result.TestTransport)
			require.Contains(t, result.Message, "specific upstream reason")
			require.Contains(t, result.Message, "account_test_rejected")
			require.NotContains(t, result.Message, a.SIWCAccessToken)
			require.Equal(t, 1, calls, "details must not trigger another model request")
		})
	}
}

func TestSIWCBatchNetworkErrorRetainsCauseWithoutCredentials(t *testing.T) {
	h, _, id := siwcAccountRowsFixture(t)
	a := h.store.FindByID(id)
	h.executeSIWCTest = func(context.Context, *auth.Account, []byte, string) (*http.Response, error) {
		return nil, fmt.Errorf("network failed for %s via http://proxy-user:proxy-password@example.test:8080", a.SIWCAccessToken)
	}
	ctx, err := proxy.WithCodexTestMode(t.Context(), "siwc")
	require.NoError(t, err)
	status, message := h.runSingleBatchTest(ctx, a)
	require.Equal(t, "failed", status)
	require.Contains(t, message, "network failed")
	require.NotContains(t, message, a.SIWCAccessToken)
	require.NotContains(t, message, "proxy-user")
	require.NotContains(t, message, "proxy-password")
}

func (siwcTestErrorReader) Read([]byte) (int, error) {
	return 0, fmt.Errorf("stream read: %w", ws.CloseError{Code: ws.StatusInternalError})
}

func TestSIWCTestPersistsSuccessRejectionAndMetadataOnlyClose(t *testing.T) {
	for _, tc := range []struct {
		name, body, status string
		code               int
		closed             bool
	}{
		{"completed", `data: {"type":"response.completed","response":{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"ok"}]}]}}` + "\n\n", "success", 200, false},
		{"not_eligible", `{"error":{"code":"subscription_sharing_user_not_eligible","message":"not eligible"}}`, "siwc_unavailable", 403, false},
		{"metadata_only", "event: codex.response.metadata\ndata: {\"type\":\"codex.response.metadata\",\"headers\":{}}\n\n", "failed", 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newTestAdminDB(t)
			id, err := db.InsertAccountWithCredentials(context.Background(), "SIWC", map[string]interface{}{"upstream_type": "siwc", "siwc_enabled": true, "siwc_registration_id": "test", "email": "test@example.test"}, "")
			require.NoError(t, err)
			store := auth.NewStore(db, nil, nil)
			t.Cleanup(store.Stop)
			off := false
			a := &auth.Account{DBID: id, UpstreamType: auth.UpstreamSIWC, SIWCRegistrationID: "test", SIWCEnabled: true, SIWCGranted: true, SIWCAccessToken: "siwc-secret", Status: auth.StatusReady, Models: []string{"gpt-6-astra"}, CodexNative: &off}
			store.AddAccount(a)
			h := &Handler{db: db, store: store, executeSIWCTest: func(context.Context, *auth.Account, []byte, string) (*http.Response, error) {
				var reader io.Reader = strings.NewReader(tc.body)
				headers := http.Header{"Content-Type": {"text/event-stream"}}
				if tc.closed {
					reader = io.MultiReader(reader, siwcTestErrorReader{})
					headers.Set("Upgrade", "websocket")
				}
				return &http.Response{StatusCode: tc.code, Header: headers, Body: io.NopCloser(reader)}, nil
			}}
			r := gin.New()
			r.GET("/accounts/:id/test", h.TestConnection)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/accounts/%d/test?test_mode=siwc&model=gpt-6-astra", id), nil))
			require.Equal(t, 200, w.Code, w.Body.String())
			row, err := db.GetAccountByID(context.Background(), id)
			require.NoError(t, err)
			result := parseSIWCTestResult(row.GetCredential(siwcTestResultKey))
			require.NotNil(t, result, w.Body.String())
			require.Equal(t, tc.status, result.Status)
			require.Equal(t, "gpt-6-astra", result.Model)
			require.NotEmpty(t, result.At)
			if tc.closed {
				require.Equal(t, 1011, result.CloseCode)
				require.Equal(t, "websocket", result.Transport)
				require.NotContains(t, w.Body.String(), `"success":true`)
			}
			if tc.code == 403 {
				require.Contains(t, result.Error, "not_eligible")
			}
			projection, err := db.ListAccountListProjection(context.Background(), "codex")
			require.NoError(t, err)
			require.Len(t, projection, 1)
			require.Equal(t, row.GetCredential(siwcTestResultKey), projection[0].GetCredential(siwcTestResultKey))
			view := h.buildAccountResponse(row, a, nil, nil, nil, true)
			require.Equal(t, tc.status, view.SIWCTestResult.Status)
			ctx, err := proxy.WithCodexTestMode(context.Background(), "siwc")
			require.NoError(t, err)
			status, _ := h.runSingleBatchTest(ctx, a)
			require.Equal(t, tc.status, status)
			row, err = db.GetAccountByID(context.Background(), id)
			require.NoError(t, err)
			batchResult := parseSIWCTestResult(row.GetCredential(siwcTestResultKey))
			require.NotNil(t, batchResult)
			require.Equal(t, tc.status, batchResult.Status)
			if tc.closed {
				require.Equal(t, 1011, batchResult.CloseCode)
			}
		})
	}
}

func TestSIWCQuotaUnavailableDoesNotKeepSamplingIncomplete(t *testing.T) {
	plain := &database.AccountRow{Credentials: map[string]interface{}{"upstream_type": "siwc"}}
	dual := &database.AccountRow{Credentials: map[string]interface{}{"upstream_type": "siwc", "codex_oauth_available": true}}
	items := []*accountListSnapshotItem{
		{ID: 1, Row: plain, SIWC: true, Enabled: true, Status: "active"},
		{ID: 2, Row: dual, SIWC: true, Enabled: true, Status: "active", UsagePercent7dOK: true, UsagePercent7d: 24},
	}
	quota := buildAccountQuotaAnalysis(items, "7d")
	Require := require.New(t)
	Require.Equal(1, quota.Total)
	Require.Equal(1, quota.Sampled)
	Require.Zero(quota.Unsampled)
	Require.Equal(1, quota.Unavailable)
	Require.False(accountListUnsampled(items[0]))
	Require.True(accountListSchedulable(items[0]))
	Require.False(isDashboardUnsampledAccount(plain, nil))
	Require.False(items[0].UsagePercent7dOK, "never fabricate quota from a model test")
}

func TestSIWCTestFailureDoesNotOverwriteNativeCredentialsOrQuota(t *testing.T) {
	db := newTestAdminDB(t)
	id, err := db.InsertAccountWithCredentials(context.Background(), "dual", map[string]interface{}{"upstream_type": "siwc", "access_token": "codex-original", "siwc_enabled": false, "codex_native_enabled": true}, "")
	require.NoError(t, err)
	store := auth.NewStore(db, nil, nil)
	t.Cleanup(store.Stop)
	a := &auth.Account{DBID: id, UpstreamType: auth.UpstreamSIWC, SIWCAccessToken: "siwc-private-token", AccessToken: "codex-original", Status: auth.StatusReady}
	h := &Handler{db: db, store: store}
	h.recordSIWCTest(a, &siwcTestResult{Status: "failed", Model: "gpt-6-astra", Error: "upstream echoed siwc-private-token"})
	row, err := db.GetAccountByID(context.Background(), id)
	require.NoError(t, err)
	require.Equal(t, "codex-original", row.GetCredential("access_token"))
	require.True(t, row.GetCredentialBool("codex_native_enabled"))
	require.False(t, row.GetCredentialBool("siwc_enabled"))
	require.Empty(t, row.GetCredential(auth.SIWCUsageProbeAtKey))
	require.NotContains(t, row.GetCredential(siwcTestResultKey), "siwc-private-token")
}

func TestSIWCExplicitTestsKeepInactiveNativeRouteHealth(t *testing.T) {
	for _, batch := range []bool{false, true} {
		for _, code := range []int{200, 401, 403, 429} {
			t.Run(fmt.Sprintf("batch_%t_status_%d", batch, code), func(t *testing.T) {
				db := newTestAdminDB(t)
				id, err := db.InsertAccountWithCredentials(context.Background(), "dual", map[string]interface{}{"upstream_type": "siwc", "access_token": "native-at", "codex_native_enabled": true, "siwc_enabled": false}, "")
				require.NoError(t, err)
				store := auth.NewStore(db, nil, nil)
				t.Cleanup(store.Stop)
				on := true
				a := &auth.Account{DBID: id, UpstreamType: auth.UpstreamSIWC, AccessToken: "native-at", SIWCAccessToken: "siwc-at", SIWCRegistrationID: "test", SIWCGranted: true, CodexNative: &on, Status: auth.StatusReady, Models: []string{"gpt-6-astra"}}
				store.AddAccount(a)
				h := &Handler{db: db, store: store, executeSIWCTest: func(context.Context, *auth.Account, []byte, string) (*http.Response, error) {
					payload := `{"error":{"code":"usage_limit_reached","message":"SIWC test rejection"}}`
					if code == 200 {
						payload = "data: {\"type\":\"error\",\"error\":{\"code\":\"usage_limit_reached\",\"message\":\"SIWC limit\"}}\n\n"
					}
					return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(payload))}, nil
				}}
				if batch {
					ctx, err := proxy.WithCodexTestMode(context.Background(), "siwc")
					require.NoError(t, err)
					status, _ := h.runSingleBatchTest(ctx, a)
					require.NotEqual(t, "success", status)
				} else {
					r := gin.New()
					r.GET("/accounts/:id/test", h.TestConnection)
					w := httptest.NewRecorder()
					r.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/accounts/%d/test?test_mode=siwc&model=gpt-6-astra", id), nil))
					require.Equal(t, 200, w.Code, w.Body.String())
				}
				require.Equal(t, auth.StatusReady, a.Status)
				require.False(t, a.IsBanned())
				require.False(t, a.UsesSIWCInference())
				row, err := db.GetAccountByID(context.Background(), id)
				require.NoError(t, err)
				require.NotNil(t, parseSIWCTestResult(row.GetCredential(siwcTestResultKey)))
				require.Equal(t, "native-at", row.GetCredential("access_token"))
				require.True(t, row.GetCredentialBool("codex_native_enabled"))
			})
		}
	}
}

func TestSIWCSchedulableRequiresActualGrantAndEnabledRoute(t *testing.T) {
	row := &database.AccountRow{Enabled: true, Credentials: map[string]interface{}{"upstream_type": "siwc", "siwc_enabled": true}}
	off := false
	a := &auth.Account{UpstreamType: auth.UpstreamSIWC, Status: auth.StatusReady, SIWCEnabled: true, SIWCGranted: true, SIWCRegistrationID: "registration", SIWCAccessToken: "token", SIWCExpiresAt: time.Now().Add(time.Hour), CodexNative: &off}
	require.True(t, siwcDispatchReady(row, a), "Codex OAuth is not needed for SIWC inference")
	a.SIWCGranted = false
	require.False(t, siwcDispatchReady(row, a))
	a.SIWCGranted = true
	a.SIWCEnabled = false
	require.False(t, siwcDispatchReady(row, a))
	a.SIWCEnabled = true
	row.Enabled = false
	require.False(t, siwcDispatchReady(row, a))
	require.False(t, siwcDispatchReady(row, nil))
}
