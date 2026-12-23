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
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func webQuotaImportFixture(email, token, accountID, planType string, expiresAt time.Time) map[string]any {
	return map[string]any{
		"email":        email,
		"type":         "chatgpt_web_at",
		"access_token": token,
		"account_id":   accountID,
		"plan_type":    planType,
		"user_id":      "user-" + accountID,
		"expires_at":   expiresAt.UTC().Format(time.RFC3339),
		"saved_at":     time.Now().UTC().Format(time.RFC3339),
	}
}

func TestWebQuotaMixedAndStandaloneImportPreservesSIWC(t *testing.T) {
	h := newSIWCImportHandler(t)
	ctx := context.Background()
	email := "plus-mixed@example.test"
	sw := siwcImportFields(t, "oaiapp_web_mixed", email)
	wq := webQuotaImportFixture(email, "web-at-mixed-secret", "ws-mixed-1", "plus", time.Now().Add(10*24*time.Hour))

	// Mixed order: web AT file comes before the SIWC grant in the same request.
	res := importSIWCFiles(t, h, "json", nil, wq, sw)
	require.Equal(t, 2, res.Total)
	require.Equal(t, 1, res.Success)
	require.Equal(t, 1, res.Updated)
	require.Zero(t, res.Failed, res.Warning)
	require.Len(t, res.AccountIDs, 1)
	id := res.AccountIDs[0]

	row, err := h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.Empty(t, row.GetCredential("access_token"))
	require.Empty(t, row.GetCredential("refresh_token"))
	require.False(t, row.GetCredentialBool("codex_native_enabled"))
	require.True(t, row.GetCredentialBool("siwc_enabled"))
	require.Equal(t, "ws-mixed-1", row.GetCredential("account_id"))
	require.Equal(t, "plus", row.GetCredential("plan_type"))
	require.False(t, siwcQuotaUnavailable(row))
	saved := auth.WebQuotaCredentialsFromRow(row)
	require.NotNil(t, saved)
	require.Equal(t, "web-at-mixed-secret", saved.AccessToken)

	acc := h.store.FindByID(id)
	require.NotNil(t, acc)
	require.False(t, acc.HasCodexOAuth())
	require.True(t, acc.HasWebQuota())
	require.True(t, acc.UsesSIWCInference())

	projection, err := h.db.ListAccountListProjection(ctx, "codex")
	require.NoError(t, err)
	require.Len(t, projection, 1)
	require.True(t, projection[0].GetCredentialBool("web_quota_available"))
	require.False(t, siwcQuotaUnavailable(projection[0]))
	projJSON, err := json.Marshal(projection[0])
	require.NoError(t, err)
	require.NotContains(t, string(projJSON), "web-at-mixed-secret")

	view := h.buildAccountResponse(projection[0], acc, nil, nil, nil, true)
	require.True(t, view.WebQuotaAvailable)
	require.NotEmpty(t, view.WebQuotaExpiresAt)
	viewJSON, err := json.Marshal(view)
	require.NoError(t, err)
	require.NotContains(t, string(viewJSON), "web-at-mixed-secret")

	// Standalone web_quota import onto an existing SW account keeps settings/groups/proxy.
	require.NoError(t, h.db.UpdateCredentials(ctx, id, map[string]any{"siwc_models": []string{"gpt-6.3-astra"}}))
	require.NoError(t, h.db.SetAccountProxyURLs(ctx, map[int64]string{id: "socks5://keep-me.invalid:1080"}))
	require.NoError(t, h.reloadSIWCAccount(ctx, id))
	updatedWQ := webQuotaImportFixture(strings.ToUpper(email), "web-at-rotated-secret", "ws-mixed-1", "plus", time.Now().Add(9*24*time.Hour))
	standalone := importSIWCFiles(t, h, "json", nil, updatedWQ)
	require.Equal(t, 1, standalone.Total)
	require.Zero(t, standalone.Success)
	require.Equal(t, 1, standalone.Updated)
	require.Zero(t, standalone.Failed, standalone.Warning)
	require.Equal(t, []int64{id}, standalone.AccountIDs)

	rows, err := h.db.ListActive(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1, "standalone web_quota import must never create a duplicate account")
	require.Equal(t, "socks5://keep-me.invalid:1080", rows[0].ProxyURL)
	require.Equal(t, []string{"gpt-6.3-astra"}, rows[0].GetCredentialStringSlice("siwc_models"))
	require.Equal(t, "web-at-rotated-secret", auth.WebQuotaCredentialsFromRow(rows[0]).AccessToken)
	require.Equal(t, "web-at-rotated-secret", h.store.FindByID(id).WebQuotaCredentialsSnapshot().AccessToken)

	// Unknown email must fail without creating an account.
	orphan := importSIWCFiles(t, h, "json", nil, webQuotaImportFixture("missing@example.test", "web-at-orphan", "ws-x", "plus", time.Now().Add(time.Hour)))
	require.Equal(t, 1, orphan.Failed)
	require.Contains(t, orphan.Warning, "未找到同邮箱")
	rows, err = h.db.ListActive(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
}

func TestWebQuotaAdminUpdateEndpointsAndRedaction(t *testing.T) {
	h := newSIWCImportHandler(t)
	ctx := context.Background()
	email := "plus-admin@example.test"
	sw := siwcImportFields(t, "oaiapp_web_admin", email)
	res := importSIWCFiles(t, h, "json", nil, sw)
	require.Len(t, res.CreatedIDs, 1)
	id := res.CreatedIDs[0]

	r := gin.New()
	r.PATCH("/accounts/:id/scheduler", h.UpdateAccountScheduler)
	r.PATCH("/accounts/:id/web-quota", h.UpdateAccountWebQuota)
	r.POST("/accounts/batch-update", h.BatchUpdateAccounts)

	wq := webQuotaImportFixture(email, "web-at-scheduler-secret", "ws-admin-1", "team", time.Now().Add(5*24*time.Hour))
	body, _ := json.Marshal(map[string]any{"web_quota": wq})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PATCH", fmt.Sprintf("/accounts/%d/scheduler", id), strings.NewReader(string(body))))
	require.Equal(t, 200, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "web-at-scheduler-secret")
	row, err := h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "ws-admin-1", row.GetCredential("account_id"))
	require.Equal(t, "team", row.GetCredential("plan_type"))
	require.False(t, row.GetCredentialBool("codex_native_enabled"))
	require.Equal(t, "web-at-scheduler-secret", h.store.FindByID(id).WebQuotaCredentialsSnapshot().AccessToken)

	wq2 := webQuotaImportFixture(email, "web-at-batch-secret", "ws-admin-1", "plus", time.Now().Add(6*24*time.Hour))
	body, _ = json.Marshal(map[string]any{"ids": []int64{id}, "web_quota": wq2})
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/accounts/batch-update", strings.NewReader(string(body))))
	require.Equal(t, 200, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "web-at-batch-secret")
	require.Equal(t, "web-at-batch-secret", h.store.FindByID(id).WebQuotaCredentialsSnapshot().AccessToken)

	wq3 := webQuotaImportFixture(email, "web-at-patch-secret", "ws-admin-1", "plus", time.Now().Add(7*24*time.Hour))
	body, _ = json.Marshal(wq3)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PATCH", fmt.Sprintf("/accounts/%d/web-quota", id), strings.NewReader(string(body))))
	require.Equal(t, 200, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "web-at-patch-secret")
	require.Equal(t, "web-at-patch-secret", h.store.FindByID(id).WebQuotaCredentialsSnapshot().AccessToken)

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PATCH", fmt.Sprintf("/accounts/%d/web-quota", id), strings.NewReader(`{"web_quota":null}`)))
	require.Equal(t, 200, w.Code, w.Body.String())
	require.False(t, h.store.FindByID(id).HasWebQuota())
	row, err = h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.True(t, siwcQuotaUnavailable(row))
}

func TestWebQuotaUsageRefreshSuccessExpiredAndUnauthorized(t *testing.T) {
	statusCode := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if statusCode != http.StatusOK {
			w.WriteHeader(statusCode)
			fmt.Fprint(w, `{"detail":"token expired"}`)
			return
		}
		require.Equal(t, "Bearer web-at-live-secret", r.Header.Get("Authorization"))
		require.Equal(t, "ws-live-2753", r.Header.Get("chatgpt-account-id"))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"plan_type":"plus","account_id":"ws-live-2753","rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":17.5,"limit_window_seconds":18000,"reset_at":1999999000},"secondary_window":{"used_percent":32,"limit_window_seconds":604800,"reset_at":1999999900}},"credits":{"has_credits":false,"unlimited":false,"balance":"0"}}`)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL))

	h := newSIWCImportHandler(t)
	h.probeUsage = nil
	email := "orbital.glories1e@example.test"
	sw := siwcImportFields(t, "oaiapp_web_live", email)
	wq := webQuotaImportFixture(email, "web-at-live-secret", "ws-live-2753", "plus", time.Now().Add(10*24*time.Hour))
	res := importSIWCFiles(t, h, "json", nil, sw, wq)
	require.Len(t, res.AccountIDs, 1)
	id := res.AccountIDs[0]
	acc := h.store.FindByID(id)
	require.NotNil(t, acc)

	r := gin.New()
	r.POST("/accounts/:id/usage/refresh", h.RefreshAccountUsage)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", fmt.Sprintf("/accounts/%d/usage/refresh", id), nil))
	require.Equal(t, 200, w.Code, w.Body.String())
	var receipt map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &receipt))
	require.Equal(t, "plus", receipt["plan_type"])
	require.InDelta(t, 17.5, receipt["usage_percent_5h"], 0.001)
	require.InDelta(t, 32, receipt["usage_percent_7d"], 0.001)
	require.NotContains(t, w.Body.String(), "web-at-live-secret")

	row, err := h.db.GetAccountByID(context.Background(), id)
	require.NoError(t, err)
	require.Empty(t, row.GetCredential(auth.SIWCUsageProbeErrorKey))
	require.False(t, row.GetCredentialBool("codex_native_enabled"))
	item := h.buildAccountListSnapshotItem(row, nil, nil, nil, nil)
	require.False(t, accountListUnsampled(item))

	// Expired web AT -> clear non-fatal error, SW scheduling untouched.
	expiredCred := &auth.WebQuotaCredentials{
		Type:        auth.WebQuotaCredentialType,
		AccessToken: "web-at-expired-secret",
		AccountID:   "ws-live-2753",
		ExpiresAt:   time.Now().Add(-time.Minute),
	}
	_, err = h.saveWebQuotaForAccount(t.Context(), id, expiredCred, "test")
	require.NoError(t, err)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", fmt.Sprintf("/accounts/%d/usage/refresh", id), nil))
	require.Equal(t, 502, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "网页版额度凭据已过期")
	row, err = h.db.GetAccountByID(context.Background(), id)
	require.NoError(t, err)
	require.Contains(t, row.GetCredential(auth.SIWCUsageProbeErrorKey), "网页版额度凭据已过期")
	require.NotContains(t, row.GetCredential(auth.SIWCUsageProbeErrorKey), "web-at-expired-secret")
	require.False(t, acc.IsBanned())
	require.Equal(t, auth.StatusReady, acc.Status)
	require.False(t, acc.HasCodexOAuth())

	// 401/403 upstream -> clear non-fatal error, never marks unauthorized/deactivated.
	liveCred := &auth.WebQuotaCredentials{
		Type:        auth.WebQuotaCredentialType,
		AccessToken: "web-at-live-secret",
		AccountID:   "ws-live-2753",
		ExpiresAt:   time.Now().Add(24 * time.Hour),
	}
	_, err = h.saveWebQuotaForAccount(t.Context(), id, liveCred, "test")
	require.NoError(t, err)
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		statusCode = code
		w = httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("POST", fmt.Sprintf("/accounts/%d/usage/refresh", id), nil))
		require.Equal(t, 502, w.Code, w.Body.String())
		require.Contains(t, w.Body.String(), "请重新导出挂载")
		row, err = h.db.GetAccountByID(context.Background(), id)
		require.NoError(t, err)
		require.Contains(t, row.GetCredential(auth.SIWCUsageProbeErrorKey), fmt.Sprintf("HTTP %d", code))
		require.NotContains(t, row.GetCredential(auth.SIWCUsageProbeErrorKey), "web-at-live-secret")
		require.False(t, acc.IsBanned())
		require.NotEqual(t, "unauthorized", acc.RuntimeStatus())
		require.Empty(t, acc.SIWCTestAuthorizationError())
	}
}
