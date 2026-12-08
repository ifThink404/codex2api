package admin

import (
	"database/sql"
	"net/http"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestSIWCIdleSettingsPersistReloadAndValidate(t *testing.T) {
	h, db, _ := newImagesSettingsHandler(t)
	get := invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil)
	require.Equal(t, http.StatusOK, get.Code)
	require.Equal(t, 900, decodeResponseCacheSettingsResponse(t, get).SIWCWSIdleTimeoutSeconds)
	for _, tc := range []struct {
		patch  map[string]any
		want   int
		status int
	}{
		{map[string]any{"siwc_ws_idle_timeout_seconds": 1800}, 1800, 200},
		{map[string]any{"site_name": "SIWC idle test"}, 1800, 200},
		{map[string]any{"siwc_ws_idle_timeout_seconds": 59}, 1800, 400},
		{map[string]any{"siwc_ws_idle_timeout_seconds": 3601}, 1800, 400},
		{map[string]any{"siwc_ws_idle_timeout_seconds": "900"}, 1800, 400},
		{map[string]any{"siwc_ws_idle_timeout_seconds": 60}, 60, 200},
		{map[string]any{"siwc_ws_idle_timeout_seconds": 3600}, 3600, 200},
	} {
		resp := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, tc.patch)
		require.Equal(t, tc.status, resp.Code, resp.Body.String())
		if tc.status == http.StatusOK {
			require.Equal(t, tc.want, decodeResponseCacheSettingsResponse(t, resp).SIWCWSIdleTimeoutSeconds)
		}
		saved, err := db.GetSystemSettings(t.Context())
		require.NoError(t, err)
		require.Equal(t, tc.want, saved.SIWCWSIdleTimeoutSeconds)
		require.Equal(t, tc.want, proxy.CurrentRuntimeSettings().SIWCWSIdleTimeoutSeconds)
		proxy.ApplyRuntimeSettings(proxy.DefaultRuntimeSettings())
		proxy.ApplyRuntimeSettingsFromSystem(saved)
		get = invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil)
		require.Equal(t, http.StatusOK, get.Code)
		require.Equal(t, tc.want, decodeResponseCacheSettingsResponse(t, get).SIWCWSIdleTimeoutSeconds)
	}
}

func TestSIWCIdleSettingsPersistenceFailureDoesNotApply(t *testing.T) {
	h, db, path := newImagesSettingsHandler(t)
	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer raw.Close()
	_, err = raw.Exec(`CREATE TRIGGER reject_siwc_settings BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'forced settings write failure'); END`)
	require.NoError(t, err)
	resp := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"siwc_ws_idle_timeout_seconds": 1800})
	require.Equal(t, http.StatusInternalServerError, resp.Code)
	saved, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.Equal(t, 900, saved.SIWCWSIdleTimeoutSeconds)
	require.Equal(t, 900, proxy.CurrentRuntimeSettings().SIWCWSIdleTimeoutSeconds)
}
