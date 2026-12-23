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

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestSIWCQuotaReusesWhamAndReportsFailureWithoutBan(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"detail":"Unauthorized"}`)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL))
	db := newTestAdminDB(t)
	id, err := db.InsertAccountWithCredentials(context.Background(), "SIWC", map[string]interface{}{"upstream_type": "siwc", "access_token": "codex-at"}, "")
	require.NoError(t, err)
	store := auth.NewStore(db, nil, nil)
	t.Cleanup(store.Stop)
	store.SetUsageProbeResponsesFallbackEnabled(false)
	off := false
	a := &auth.Account{DBID: id, UpstreamType: auth.UpstreamSIWC, SIWCRegistrationID: "test-registration", SIWCEnabled: true, SIWCGranted: true, AccessToken: "codex-at", SIWCAccessToken: "siwc-at", Status: auth.StatusReady, CodexNative: &off}
	store.AddAccount(a)
	var inferenceCalls int
	h := &Handler{db: db, store: store, executeUsageProbe: func(context.Context, *auth.Account, []byte, string, string, string, *proxy.DeviceProfileConfig, http.Header, ...bool) (*http.Response, error) {
		inferenceCalls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"))}, nil
	}}
	for _, mode := range []string{"auto", "siwc", "codex"} {
		ctx, err := proxy.WithCodexTestMode(context.Background(), mode)
		require.NoError(t, err)
		_, _, stopped := h.batchTestWhamPreflight(ctx, a, "gpt-6-astra")
		require.False(t, stopped)
	}
	require.Zero(t, calls, "SIWC connection tests must not require Codex WHAM access")
	r := gin.New()
	r.POST("/accounts/:id/usage/refresh", h.RefreshAccountUsage)
	w := httptest.NewRecorder()
	require.True(t, a.NeedsUsageProbe(time.Minute))
	r.ServeHTTP(w, httptest.NewRequest("POST", fmt.Sprintf("/accounts/%d/usage/refresh", id), nil))
	require.Equal(t, 502, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "401")
	require.Zero(t, inferenceCalls, "disabled fallback must remain disabled")
	require.Equal(t, 1, calls)
	require.False(t, a.IsBanned())
	require.Equal(t, auth.StatusReady, a.Status)
	require.False(t, a.NeedsUsageProbe(time.Minute), "missing quota must not continuously trigger background probes")
	require.False(t, a.NeedsUsageProbe(0), "force-all refresh still observes quota backoff")
	require.True(t, whamDailyUsageChannelSupported(a), "keep the original official usage query")
	row, err := db.GetAccountByID(context.Background(), id)
	require.NoError(t, err)
	require.NotEmpty(t, row.GetCredential(auth.SIWCUsageProbeAtKey))
	require.Contains(t, row.GetCredential(auth.SIWCUsageProbeErrorKey), "401")
	require.NotContains(t, row.GetCredential(auth.SIWCUsageProbeErrorKey), "siwc-at")
	view := h.buildAccountResponse(row, a, nil, nil, nil, true)
	require.Contains(t, view.SIWCUsageProbeError, "401")
	projection, err := db.ListAccountListProjection(context.Background(), "codex")
	require.NoError(t, err)
	require.Len(t, projection, 1)
	require.Equal(t, row.GetCredential(auth.SIWCUsageProbeAtKey), projection[0].GetCredential(auth.SIWCUsageProbeAtKey))
	require.Contains(t, projection[0].GetCredential(auth.SIWCUsageProbeErrorKey), "401")
	item := h.buildAccountListSnapshotItem(row, nil, nil, nil, nil)
	require.False(t, accountListUnsampled(item), "an unavailable SIWC authorization belongs to its own status category")
	require.True(t, accountListAuthorizationFailed(item))
	require.False(t, accountListSIWCAuthorizationFailed(item))
	require.Empty(t, a.SIWCTestAuthorizationError(), "a quota probe cannot create a persistent test failure")
	store.SetUsageProbeResponsesFallbackEnabled(true)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", fmt.Sprintf("/accounts/%d/usage/refresh", id), nil))
	require.Equal(t, 502, w.Code, w.Body.String())
	require.Equal(t, 2, calls, "a deliberate single-account recheck is still allowed")
	require.Zero(t, inferenceCalls, "SIWC quota query never spends inference tokens")
}

func TestSIWCBulkExportPreservesRegistrationAndRejectsTXT(t *testing.T) {
	f := newSIWCAdminFixture(t)
	start, callback := f.start(t)
	w := f.request("POST", "/exchange-code", map[string]interface{}{"session_id": start["session_id"], "callback_url": callback}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var summary struct {
		AccountID int64 `json:"account_id"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &summary))
	group := f.r.Group("/api/admin")
	group.Use(f.h.adminAuthMiddleware())
	group.GET("/accounts/export", f.h.ExportAccounts)
	for _, tc := range []struct {
		format string
		status int
	}{{"json", 200}, {"txt", 400}} {
		req := httptest.NewRequest("GET", fmt.Sprintf("/api/admin/accounts/export?channel=codex&filter=all&format=%s&ids=%d", tc.format, summary.AccountID), nil)
		req.Header.Set("X-Admin-Key", "test-admin-secret")
		w = httptest.NewRecorder()
		f.r.ServeHTTP(w, req)
		require.Equal(t, tc.status, w.Code, w.Body.String())
		if tc.status != 200 {
			require.Contains(t, w.Body.String(), "JSON")
			require.NotContains(t, w.Body.String(), "refresh-secret")
			continue
		}
		require.Contains(t, w.Header().Get("Cache-Control"), "no-store")
		var entries []auth.SIWCCredentials
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &entries))
		require.Len(t, entries, 1)
		require.Equal(t, "chatgpt_siwc", entries[0].Type)
		require.Equal(t, "oaiapp_test", entries[0].ClientID)
		require.Equal(t, "access-secret", entries[0].AccessToken)
		require.Equal(t, "refresh-secret", entries[0].RefreshToken)
		require.NotEmpty(t, entries[0].IDToken)
		imported := parseFlatJSONImportTokens(w.Body.Bytes())
		require.Len(t, imported, 1)
		require.NotNil(t, imported[0].siwc)
		require.Empty(t, imported[0].refreshToken, "SIWC RT must not reach the legacy Codex importer")
		require.Empty(t, imported[0].accessToken)
	}
	require.EqualValues(t, 1, f.calls.Load(), "export does not refresh or rotate RT")
}
