package admin

import (
	"database/sql"
	"net/http"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestRequestIntervalSettingsTogglePersistsAndRollsBack(t *testing.T) {
	h, db, path := newImagesSettingsHandler(t)
	require.False(t, proxy.CurrentRuntimeSettings().RequestIntervalEnabled)
	require.False(t, auth.RequestIntervalEnabled())
	for _, enabled := range []bool{true, false, true} {
		response := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"request_interval_enabled": enabled, "request_interval_ms": 1250})
		require.Equal(t, 200, response.Code, response.Body.String())
		response = invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"site_name": "preserve pacing"})
		require.Equal(t, 200, response.Code)
		saved, err := db.GetSystemSettings(t.Context())
		require.NoError(t, err)
		require.Equal(t, enabled, saved.RequestIntervalEnabled)
		require.Equal(t, 1250, saved.RequestIntervalMS)
		proxy.ApplyRuntimeSettingsFromSystem(saved)
		require.Equal(t, enabled, auth.RequestIntervalEnabled())
	}
	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer raw.Close()
	_, err = raw.Exec(`CREATE TRIGGER reject_interval BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'forced interval write failure'); END`)
	require.NoError(t, err)
	response := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"request_interval_enabled": false})
	require.Equal(t, 500, response.Code)
	require.True(t, auth.RequestIntervalEnabled(), "failed writes must not disable fresh-admission pacing")
}
