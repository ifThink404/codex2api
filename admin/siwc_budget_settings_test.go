package admin

import (
	"database/sql"
	"net/http"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestSIWCBudgetSettingsPersistReloadAndValidate(t *testing.T) {
	h, db, _ := newImagesSettingsHandler(t)
	get := invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil)
	require.Equal(t, http.StatusOK, get.Code)
	initial := decodeResponseCacheSettingsResponse(t, get)
	require.Equal(t, 256, initial.SIWCWSMaxConnections)
	require.Equal(t, 2048, initial.SIWCHistorySpillMaxMiB)
	for _, tc := range []struct {
		patch               map[string]any
		pool, spill, status int
	}{
		{map[string]any{"siwc_ws_max_connections": 1024, "siwc_history_spill_max_mib": 4096}, 1024, 4096, 200},
		{map[string]any{"site_name": "SIWC budget test"}, 1024, 4096, 200},
		{map[string]any{"siwc_ws_max_connections": 0}, 1024, 4096, 400},
		{map[string]any{"siwc_ws_max_connections": 16385, "siwc_history_spill_max_mib": 2048}, 1024, 4096, 400},
		{map[string]any{"siwc_history_spill_max_mib": 0}, 1024, 4096, 400},
		{map[string]any{"siwc_ws_max_connections": 512, "siwc_history_spill_max_mib": 65537}, 1024, 4096, 400},
		{map[string]any{"siwc_history_spill_max_mib": 0.5}, 1024, 4096, 400},
		{map[string]any{"siwc_ws_max_connections": "512"}, 1024, 4096, 400},
		{map[string]any{"siwc_ws_max_connections": 1, "siwc_history_spill_max_mib": 1}, 1, 1, 200},
		{map[string]any{"siwc_ws_max_connections": 16384, "siwc_history_spill_max_mib": 65536}, 16384, 65536, 200},
	} {
		resp := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, tc.patch)
		require.Equal(t, tc.status, resp.Code, resp.Body.String())
		saved, err := db.GetSystemSettings(t.Context())
		require.NoError(t, err)
		require.Equal(t, tc.pool, saved.SIWCWSMaxConnections)
		require.Equal(t, tc.spill, saved.SIWCHistorySpillMaxMiB)
		require.Equal(t, tc.pool, proxy.CurrentRuntimeSettings().SIWCWSMaxConnections)
		require.Equal(t, tc.spill, proxy.CurrentRuntimeSettings().SIWCHistorySpillMaxMiB)
		proxy.ApplyRuntimeSettings(proxy.DefaultRuntimeSettings())
		proxy.ApplyRuntimeSettingsFromSystem(saved)
		get = invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil)
		require.Equal(t, http.StatusOK, get.Code)
		got := decodeResponseCacheSettingsResponse(t, get)
		require.Equal(t, tc.pool, got.SIWCWSMaxConnections)
		require.Equal(t, tc.spill, got.SIWCHistorySpillMaxMiB)
		require.Equal(t, 900, got.SIWCWSIdleTimeoutSeconds)
	}
}

func TestSIWCBudgetSettingsPersistenceFailureDoesNotApply(t *testing.T) {
	for _, field := range []string{"siwc_ws_max_connections", "siwc_history_spill_max_mib"} {
		t.Run(field, func(t *testing.T) {
			h, db, path := newImagesSettingsHandler(t)
			raw, err := sql.Open("sqlite", path)
			require.NoError(t, err)
			defer raw.Close()
			_, err = raw.Exec(`CREATE TRIGGER reject_siwc_settings BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'forced settings write failure'); END`)
			require.NoError(t, err)
			resp := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{field: 512})
			require.Equal(t, http.StatusInternalServerError, resp.Code)
			saved, err := db.GetSystemSettings(t.Context())
			require.NoError(t, err)
			require.Equal(t, 256, saved.SIWCWSMaxConnections)
			require.Equal(t, 2048, saved.SIWCHistorySpillMaxMiB)
			require.Equal(t, 256, proxy.CurrentRuntimeSettings().SIWCWSMaxConnections)
			require.Equal(t, 2048, proxy.CurrentRuntimeSettings().SIWCHistorySpillMaxMiB)
		})
	}
}
