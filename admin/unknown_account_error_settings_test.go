package admin

import (
	"database/sql"
	"net/http"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestUnknownAccountErrorSettingsDefaultPersistenceAndFailure(t *testing.T) {
	h, db, path := newImagesSettingsHandler(t)
	res := invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil)
	require.True(t, decodeResponseCacheSettingsResponse(t, res).KeepAccountsAvailableOnUnknownErrors)
	for _, enabled := range []bool{false, true} {
		res = invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"keep_accounts_available_on_unknown_errors": enabled})
		require.Equal(t, 200, res.Code, res.Body.String())
		require.Equal(t, enabled, auth.KeepAccountsAvailableOnUnknownErrors())
		persisted, err := db.GetSystemSettings(t.Context())
		require.NoError(t, err)
		require.Equal(t, !enabled, persisted.UnknownAccountErrorProtectionDisabled)
		proxy.ApplyRuntimeSettings(proxy.DefaultRuntimeSettings())
		res = invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"site_name": "retain saved policy"})
		require.Equal(t, 200, res.Code, res.Body.String())
		require.Equal(t, enabled, auth.KeepAccountsAvailableOnUnknownErrors())
		proxy.ApplyRuntimeSettingsFromSystem(persisted)
		require.Equal(t, enabled, auth.KeepAccountsAvailableOnUnknownErrors())
	}
	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer raw.Close()
	_, err = raw.Exec(`CREATE TRIGGER reject_unknown_policy BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'forced failure'); END`)
	require.NoError(t, err)
	res = invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"keep_accounts_available_on_unknown_errors": false})
	require.Equal(t, 500, res.Code, res.Body.String())
	require.True(t, auth.KeepAccountsAvailableOnUnknownErrors())
}
