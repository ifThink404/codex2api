package admin

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestSIWCOAuthAddedByEmailKeepsOneAccountAndSettings(t *testing.T) {
	f := newSIWCAdminFixture(t)
	start, callback := f.start(t)
	w := f.request("POST", "/exchange-code", map[string]interface{}{"session_id": start["session_id"], "callback_url": callback}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var registered struct {
		AccountID int64 `json:"account_id"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &registered))
	ctx := context.Background()
	require.NoError(t, f.h.db.UpdateCredentials(ctx, registered.AccountID, map[string]interface{}{"codex_bps_profile": "excel", "custom_headers": map[string]string{"X-Keep": "yes"}, "siwc_models": []string{"gpt-6-astra"}}))
	require.NoError(t, f.h.db.SetAccountProxyURLs(ctx, map[int64]string{registered.AccountID: "socks5://original.invalid:1234"}))
	for i := 0; i < 2; i++ {
		id, updated, err := f.h.upsertOAuthIdentityAccount(ctx, "ignore name", "http://auth-only.invalid", tokenCredentialSeed{email: "Same@Example.test", accessToken: "native-at", refreshToken: "native-rt", expiresAt: time.Now().Add(time.Hour)}, "oauth")
		require.NoError(t, err)
		require.True(t, updated)
		require.Equal(t, registered.AccountID, id)
		row, err := f.h.db.GetAccountByID(ctx, id)
		require.NoError(t, err)
		require.Equal(t, "native-at", row.GetCredential("access_token"))
		require.Equal(t, "native-rt", row.GetCredential("refresh_token"))
		require.True(t, row.GetCredentialBool("siwc_enabled"))
		require.False(t, row.GetCredentialBool("codex_native_enabled"))
		require.False(t, row.GetCredentialBool("codex_bps_enabled"))
		require.Equal(t, "excel", row.GetCredential("codex_bps_profile"))
		require.Equal(t, "yes", row.GetCredentialStringMap("custom_headers")["X-Keep"])
		require.Equal(t, "socks5://original.invalid:1234", row.ProxyURL)
		rows, err := f.h.db.ListActive(ctx)
		require.NoError(t, err)
		require.Len(t, rows, 1)
	}
}

func TestSIWCQuotaMissingNativeCredentialIsExplicitAndDoesNotInfer(t *testing.T) {
	f := newSIWCAdminFixture(t)
	f.h.store = auth.NewStore(f.h.db, nil, nil)
	defer f.h.store.Stop()
	start, callback := f.start(t)
	w := f.request("POST", "/exchange-code", map[string]interface{}{"session_id": start["session_id"], "callback_url": callback}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var registered struct {
		AccountID int64 `json:"account_id"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &registered))
	a := f.h.store.FindByID(registered.AccountID)
	require.NotNil(t, a)
	require.False(t, a.HasCodexOAuth())
	require.Empty(t, a.GetAccessToken())
	require.Equal(t, "access-secret", a.SIWCAccessToken)
	err := f.h.ProbeUsageSnapshot(context.Background(), a)
	require.ErrorIs(t, err, errSIWCMissingCodexOAuth)
	require.False(t, a.IsBanned())
	require.True(t, a.SIWCSupportsModel("gpt-6-astra"))
	row, err := f.h.db.GetAccountByID(context.Background(), a.ID())
	require.NoError(t, err)
	require.Contains(t, row.GetCredential(auth.SIWCUsageProbeErrorKey), "Codex OAuth")
	view := f.h.buildAccountResponse(row, a, nil, nil, nil, true)
	require.False(t, view.CodexOAuthAvailable)
	update, err := parseAccountSchedulerUpdate(updateAccountSchedulerReq{CodexNativeEnabled: json.RawMessage(`true`)})
	require.NoError(t, err)
	require.ErrorContains(t, f.h.validateAccountRouteCredentials(context.Background(), []int64{a.ID()}, update), "Codex OAuth")
}

func TestSIWCThreeRoutesAreExclusive(t *testing.T) {
	for _, route := range []string{"codex_native_enabled", "codex_bps_enabled", "siwc_enabled"} {
		var req updateAccountSchedulerReq
		require.NoError(t, json.Unmarshal([]byte(`{"`+route+`":true}`), &req))
		update, err := parseAccountSchedulerUpdate(req)
		require.NoError(t, err)
		for _, key := range []string{"codex_native_enabled", "codex_bps_enabled", "siwc_enabled"} {
			require.Equal(t, key == route, update.CredentialUpdates[key])
		}
	}
	_, err := parseAccountSchedulerUpdate(updateAccountSchedulerReq{CodexNativeEnabled: json.RawMessage(`true`), SIWCEnabled: json.RawMessage(`true`)})
	require.Error(t, err)
}
