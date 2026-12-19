package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestSIWCAuthorizationUsesExistingAccountSettingsAndQuota(t *testing.T) {
	f := newSIWCAdminFixture(t)
	f.h.store = auth.NewStore(f.h.db, nil, &database.SystemSettings{MaxConcurrency: 10, TestModel: "gpt-6-astra"})
	t.Cleanup(f.h.store.Stop)
	start, callback := f.start(t)
	w := f.request("POST", "/exchange-code", map[string]interface{}{"session_id": start["session_id"], "callback_url": callback}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var result struct {
		AccountID int64 `json:"account_id"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	a := f.h.store.FindByID(result.AccountID)
	require.NotNil(t, a, "authorization immediately loads the ordinary account pool")
	require.False(t, a.IsRelayStyle())
	row, err := f.h.db.GetAccountByID(context.Background(), a.ID())
	require.NoError(t, err)
	require.Equal(t, "oauth", row.Type)
	view := f.h.buildAccountResponse(row, a, nil, nil, nil, true)
	require.True(t, view.SIWCEnabled)
	require.NotNil(t, view.CodexNativeEnabled)
	require.False(t, *view.CodexNativeEnabled)
	require.False(t, view.CodexBPSEnabled)
	require.False(t, view.ATOnly, "existing token-refresh action must remain enabled")
	model, err := f.h.connectionTestModelForAccount(context.Background(), a, "")
	require.NoError(t, err, "no separate model sync is required before testing")
	require.Equal(t, "gpt-6-astra", model)
	payload, err := f.h.buildAccountConnectionTestPayload(context.Background(), a, model, auth.ClaudeSecurityConfig{})
	require.NoError(t, err)
	require.NotContains(t, string(payload), "session_id", "public inference test should not build a Codex identity")

	require.NoError(t, f.h.db.UpdateOAuthAccountCredentials(context.Background(), a.ID(), map[string]interface{}{"access_token": "native-at", "refresh_token": "native-rt", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)}, row.ProxyURL))
	require.NoError(t, f.h.store.ReloadSIWCAccount(context.Background(), a.ID()))
	require.Equal(t, "access-secret", a.SIWCAccessToken)
	require.Equal(t, "native-at", a.GetAccessToken())
	var quotaCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		quotaCalls++
		require.Equal(t, "Bearer native-at", r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"plan_type":"pro","rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":23,"limit_window_seconds":18000,"reset_after_seconds":900}}}`)
	}))
	t.Cleanup(server.Close)
	restore := proxy.SetWhamUsageURLForTest(server.URL)
	t.Cleanup(restore)
	a.MarkSubscriptionExpiryProbed(time.Now()) // Keep the quota test entirely local.
	f.h.store.SetUsageProbeResponsesFallbackEnabled(false)
	require.NoError(t, f.h.ProbeUsageSnapshot(context.Background(), a))
	require.Equal(t, 1, quotaCalls)
	view = f.h.buildAccountResponse(row, a, nil, nil, nil, true)
	require.Equal(t, "pro", view.PlanType)
	require.NotNil(t, view.UsagePercent5h)
	require.EqualValues(t, 23, *view.UsagePercent5h)

	// Save through the existing account settings endpoint, not a SIWC panel.
	r := gin.New()
	r.PATCH("/accounts/:id/scheduler", f.h.UpdateAccountScheduler)
	r.POST("/accounts/batch-update", f.h.BatchUpdateAccounts)
	for _, body := range []string{
		`{"siwc_enabled":false,"codex_native_enabled":true,"codex_bps_enabled":false,"siwc_transport":"http"}`,
		`{"siwc_enabled":true,"codex_native_enabled":false,"codex_bps_enabled":false,"siwc_transport":"auto"}`,
	} {
		w = httptest.NewRecorder()
		req := httptest.NewRequest("PATCH", fmt.Sprintf("/accounts/%d/scheduler", a.ID()), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		require.Equal(t, 200, w.Code, w.Body.String())
		require.Same(t, a, f.h.store.FindByID(a.ID()), "settings preserve active-slot ownership")
		var settings struct {
			Enabled bool `json:"siwc_enabled"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &settings))
		require.Equal(t, settings.Enabled, proxy.RequestUsesSIWC(context.Background(), a, model))
	}
	legacy, err := f.h.db.InsertAccount(context.Background(), "legacy", "legacy-rt", "")
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/accounts/batch-update", strings.NewReader(fmt.Sprintf(`{"ids":[%d,%d],"siwc_enabled":true}`, a.ID(), legacy)))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	require.Equal(t, 400, w.Code, "an ordinary Codex grant cannot be relabeled as SIWC")
}

func TestSIWCQuotaUnauthorizedDoesNotDisableAccount(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"detail":"Unauthorized"}`, http.StatusUnauthorized)
	}))
	t.Cleanup(server.Close)
	restore := proxy.SetWhamUsageURLForTest(server.URL)
	t.Cleanup(restore)
	store := auth.NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	store.SetUsageProbeResponsesFallbackEnabled(false)
	a := &auth.Account{DBID: 1, UpstreamType: auth.UpstreamSIWC, AccessToken: "native-codex-at", SIWCAccessToken: "siwc-at", SIWCEnabled: true, SIWCGranted: true, Status: auth.StatusReady}
	store.AddAccount(a)
	h := &Handler{store: store}
	err := h.ProbeUsageSnapshot(context.Background(), a)
	require.ErrorContains(t, err, "401")
	require.Equal(t, auth.StatusReady, a.Status)
	require.False(t, a.IsBanned())
	_, known := a.GetUsagePercent5h()
	require.False(t, known, "failed quota query must not fabricate remaining quota")
}
