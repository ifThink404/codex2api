package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func newOpenAIAuthorizationFlowFixture(t *testing.T, oauthEmail string) *siwcAdminFixture {
	t.Helper()
	f := newSIWCAdminFixture(t)
	f.h.store = auth.NewStore(f.h.db, nil, &database.SystemSettings{MaxConcurrency: 10, LazyMode: true})
	t.Cleanup(f.h.store.Stop)
	newOAuthExchangeTestServerWithIDToken(t, makeOAuthTestIDToken(oauthEmail, "flow-workspace", "pro"))
	f.r.POST("/api/admin/oauth/generate-auth-url", f.h.GenerateOAuthURL)
	f.r.POST("/api/admin/oauth/exchange-code", f.h.ExchangeOAuthCode)
	f.r.POST("/api/admin/accounts/:id/oauth/exchange-code", f.h.UpdateOAuthAccountCode)
	f.r.DELETE("/api/admin/oauth/sessions/:id", f.h.CancelOAuthSession)
	f.r.GET("/auth/callback", f.h.OAuthCallback)
	return f
}

func flowRequest(f *siwcAdminFixture, method, path string, body any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, "/api/admin"+path, strings.NewReader(string(b)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Admin-Key", "test-admin-secret")
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, r)
	return w
}

func flowGrant(t *testing.T, f *siwcAdminFixture, kind string, target int64) *httptest.ResponseRecorder {
	t.Helper()
	prefix := "/oauth"
	if kind == "siwc" {
		prefix += "/siwc"
	}
	w := flowRequest(f, "POST", prefix+"/generate-auth-url", map[string]any{"account_id": target})
	require.Equal(t, 200, w.Code, w.Body.String())
	var start map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &start))
	u, err := url.Parse(start["auth_url"].(string))
	require.NoError(t, err)
	f.nonce = u.Query().Get("nonce")
	if kind == "siwc" {
		callback := start["redirect_uri"].(string) + "?" + url.Values{"code": {"synthetic"}, "state": {u.Query().Get("state")}, "client_id": {"oaiapp_test"}}.Encode()
		return flowRequest(f, "POST", prefix+"/exchange-code", map[string]any{"session_id": start["session_id"], "callback_url": callback, "enable_inference": true})
	}
	path := "/oauth/exchange-code"
	if target > 0 {
		path = fmt.Sprintf("/accounts/%d/oauth/exchange-code", target)
	}
	return flowRequest(f, "POST", path, map[string]any{"session_id": start["session_id"], "code": "synthetic", "state": u.Query().Get("state")})
}

func flowAccountID(t *testing.T, body []byte, kind string) int64 {
	t.Helper()
	var result map[string]any
	require.NoError(t, json.Unmarshal(body, &result))
	key := "id"
	if kind == "siwc" {
		key = "account_id"
	}
	value, ok := result[key].(float64)
	require.True(t, ok, string(body))
	return int64(value)
}

func TestOpenAIAuthorizationFlowBothOrders(t *testing.T) {
	for _, first := range []string{"codex", "siwc"} {
		t.Run(first, func(t *testing.T) {
			f := newOpenAIAuthorizationFlowFixture(t, "same@example.test")
			ctx := context.Background()
			w := flowGrant(t, f, first, 0)
			require.Equal(t, 200, w.Code, w.Body.String())
			id := flowAccountID(t, w.Body.Bytes(), first)
			row, err := f.h.db.GetAccountByID(ctx, id)
			require.NoError(t, err)
			// Closing/skipping here requires no rollback and leaves a usable row.
			require.Equal(t, first == "codex", row.GetCredentialBool("codex_bps_enabled"))
			require.Equal(t, first == "siwc", row.GetCredentialBool("siwc_enabled"))
			const pinned = "http://fixed-proxy.invalid:8080"
			require.NoError(t, f.h.db.SetAccountProxyURLs(ctx, map[int64]string{id: pinned}))
			require.NoError(t, f.h.db.UpdateCredentials(ctx, id, map[string]any{
				"models": []string{"gpt-6-astra"}, "siwc_models": []string{"gpt-6-*"},
				"siwc_transport": "http", "custom_headers": map[string]string{"X-Configured": "keep"},
			}))
			second := "siwc"
			if first == "siwc" {
				second = "codex"
			}
			w = flowGrant(t, f, second, id)
			require.Equal(t, 200, w.Code, w.Body.String())
			require.Equal(t, id, flowAccountID(t, w.Body.Bytes(), second))
			row, err = f.h.db.GetAccountByID(ctx, id)
			require.NoError(t, err)
			require.True(t, row.GetCredentialBool("siwc_enabled"))
			require.False(t, row.GetCredentialBool("codex_bps_enabled"))
			require.False(t, row.GetCredentialBool("codex_native_enabled"))
			require.Equal(t, pinned, row.ProxyURL)
			require.Equal(t, []string{"gpt-6-astra"}, row.GetCredentialStringSlice("models"))
			require.Equal(t, []string{"gpt-6-*"}, row.GetCredentialStringSlice("siwc_models"))
			require.Equal(t, "http", row.GetCredential("siwc_transport"))
			require.Equal(t, map[string]string{"X-Configured": "keep"}, row.GetCredentialStringMap("custom_headers"))
			require.NotEmpty(t, row.GetCredential("refresh_token"))
			require.NotEmpty(t, row.GetCredential("siwc_registration_id"))
			accounts, err := f.h.db.ListActive(ctx)
			require.NoError(t, err)
			require.Len(t, accounts, 1)
			// Reauthorizing SIWC also selects SIWC, without replacing either grant.
			require.NoError(t, f.h.db.UpdateCredentials(ctx, id, map[string]any{"siwc_enabled": false, "codex_bps_enabled": true}))
			w = flowGrant(t, f, "siwc", id)
			require.Equal(t, 200, w.Code, w.Body.String())
			row, err = f.h.db.GetAccountByID(ctx, id)
			require.NoError(t, err)
			require.True(t, row.GetCredentialBool("siwc_enabled"))
			require.False(t, row.GetCredentialBool("codex_bps_enabled"))
			require.NotEmpty(t, row.GetCredential("refresh_token"))
			require.Equal(t, pinned, row.ProxyURL)
		})
	}
}

func TestOpenAIAuthorizationFlowRejectsDifferentEmailWithoutLosingFirstGrant(t *testing.T) {
	for _, first := range []string{"codex", "siwc"} {
		t.Run(first, func(t *testing.T) {
			f := newOpenAIAuthorizationFlowFixture(t, "other@example.test")
			w := flowGrant(t, f, first, 0)
			require.Equal(t, 200, w.Code, w.Body.String())
			id := flowAccountID(t, w.Body.Bytes(), first)
			second := "siwc"
			if first == "siwc" {
				second = "codex"
			}
			w = flowGrant(t, f, second, id)
			require.Equal(t, 400, w.Code, w.Body.String())
			accounts, err := f.h.db.ListActive(context.Background())
			require.NoError(t, err)
			require.Len(t, accounts, 1)
			require.Equal(t, first == "siwc", accounts[0].GetCredentialBool("siwc_enabled"))
			require.Equal(t, first == "codex", accounts[0].GetCredentialBool("codex_bps_enabled"))
		})
	}
}

func TestOpenAIOAuthTargetAndProxyAreBoundToSession(t *testing.T) {
	f := newOpenAIAuthorizationFlowFixture(t, "same@example.test")
	ctx := context.Background()
	id, err := f.h.db.InsertAccount(ctx, "codex", "synthetic", "")
	require.NoError(t, err)
	_, err = f.h.db.InsertProxy(ctx, "http://pool.invalid:8080", "")
	require.NoError(t, err)
	f.h.store.SetProxyPoolEnabled(true)
	require.NoError(t, f.h.store.ReloadProxyPool())
	w := flowRequest(f, "POST", "/oauth/generate-auth-url", map[string]any{"account_id": id})
	require.Equal(t, 200, w.Code, w.Body.String())
	var link struct {
		SessionID string `json:"session_id"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &link))
	sess, ok := globalOAuthStore.get(link.SessionID)
	require.True(t, ok)
	require.Equal(t, id, sess.AccountID)
	require.Equal(t, "http://pool.invalid:8080", sess.ProxyURL)
	other, err := f.h.db.InsertAccount(ctx, "other", "synthetic-other", "")
	require.NoError(t, err)
	w = flowRequest(f, "POST", fmt.Sprintf("/accounts/%d/oauth/exchange-code", other), map[string]any{"session_id": link.SessionID, "code": "no-network", "state": sess.State})
	require.Equal(t, 400, w.Code, w.Body.String())
	// A public callback must not bypass the target-account update's identity checks.
	w = httptest.NewRecorder()
	f.r.ServeHTTP(w, httptest.NewRequest("GET", "/auth/callback?code=no-network&state="+url.QueryEscape(sess.State), nil))
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "返回账号授权窗口")
	require.Nil(t, sess.ExchangeResult)
	_, ok = globalOAuthStore.get(link.SessionID)
	require.True(t, ok, "manual confirmation must still be available")
	w = flowRequest(f, "DELETE", "/oauth/sessions/"+link.SessionID, nil)
	require.Equal(t, 204, w.Code)
	_, ok = globalOAuthStore.get(link.SessionID)
	require.False(t, ok)
	for _, path := range []string{"/oauth/generate-auth-url", "/oauth/siwc/generate-auth-url"} {
		w = flowRequest(f, "POST", path, map[string]any{"account_id": id, "proxy_url": "invalid://proxy"})
		require.Equal(t, 409, w.Code, "invalid proxy must not silently fall back to direct: %s", w.Body.String())
	}
}
