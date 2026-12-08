package admin

import (
	"database/sql"
	"net/http"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestSIWCPayloadSettingsPersistReloadAndValidate(t *testing.T) {
	h, db, _ := newImagesSettingsHandler(t)
	initial := decodeResponseCacheSettingsResponse(t, invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil))
	require.Equal(t, 15, initial.SIWCWSMaxPayloadMiB)
	for _, tc := range []struct {
		patch        map[string]any
		want, status int
	}{
		{map[string]any{"siwc_ws_max_payload_mib": 8}, 8, 200},
		{map[string]any{"site_name": "SIWC payload test"}, 8, 200},
		{map[string]any{"siwc_ws_max_payload_mib": 0}, 8, 400},
		{map[string]any{"siwc_ws_max_payload_mib": 16}, 8, 400},
		{map[string]any{"siwc_ws_max_payload_mib": 0.5}, 8, 400},
		{map[string]any{"siwc_ws_max_payload_mib": "8"}, 8, 400},
		{map[string]any{"siwc_ws_max_payload_mib": 1}, 1, 200},
		{map[string]any{"siwc_ws_max_payload_mib": 15}, 15, 200},
	} {
		resp := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, tc.patch)
		require.Equal(t, tc.status, resp.Code, resp.Body.String())
		saved, err := db.GetSystemSettings(t.Context())
		require.NoError(t, err)
		require.Equal(t, tc.want, saved.SIWCWSMaxPayloadMiB)
		require.Equal(t, tc.want, proxy.CurrentRuntimeSettings().SIWCWSMaxPayloadMiB)
		proxy.ApplyRuntimeSettings(proxy.DefaultRuntimeSettings())
		proxy.ApplyRuntimeSettingsFromSystem(saved)
		got := decodeResponseCacheSettingsResponse(t, invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil))
		require.Equal(t, tc.want, got.SIWCWSMaxPayloadMiB)
		require.Equal(t, 256, got.SIWCWSMaxConnections)
	}
}

func TestSIWCPayloadSettingsPersistenceFailureDoesNotApply(t *testing.T) {
	h, db, path := newImagesSettingsHandler(t)
	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer raw.Close()
	_, err = raw.Exec(`CREATE TRIGGER reject_siwc_payload BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'forced settings write failure'); END`)
	require.NoError(t, err)
	resp := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"siwc_ws_max_payload_mib": 8})
	require.Equal(t, http.StatusInternalServerError, resp.Code)
	saved, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.Equal(t, 15, saved.SIWCWSMaxPayloadMiB)
	require.Equal(t, 15, proxy.CurrentRuntimeSettings().SIWCWSMaxPayloadMiB)
}
