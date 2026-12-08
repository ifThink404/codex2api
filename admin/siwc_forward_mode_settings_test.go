package admin

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestSIWCForwardModeSettings(t *testing.T) {
	h, db, path := newImagesSettingsHandler(t)
	read := func() string {
		response := invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil)
		require.Equal(t, 200, response.Code)
		var body struct {
			Mode string `json:"siwc_forward_mode"`
		}
		require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
		return body.Mode
	}
	require.Equal(t, "off", read())
	for _, mode := range []string{"stateless", "all", "off", "all"} {
		response := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"siwc_forward_mode": mode})
		require.Equal(t, 200, response.Code, response.Body.String())
		saved, err := db.GetSystemSettings(t.Context())
		require.NoError(t, err)
		require.Equal(t, mode, saved.SIWCForwardMode)
		proxy.ApplyRuntimeSettings(proxy.DefaultRuntimeSettings())
		proxy.ApplyRuntimeSettingsFromSystem(saved)
		require.Equal(t, mode, read())
	}
	for _, value := range []any{"", "enabled", true, 1} {
		response := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"siwc_forward_mode": value})
		require.Equal(t, 400, response.Code)
		require.Equal(t, "all", read())
	}
	response := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"site_name": "preserve forwarding mode"})
	require.Equal(t, 200, response.Code)
	require.Equal(t, "all", read())
	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer raw.Close()
	_, err = raw.Exec(`CREATE TRIGGER reject_forward_mode BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'forced write failure'); END`)
	require.NoError(t, err)
	response = invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"siwc_forward_mode": "off"})
	require.Equal(t, 500, response.Code)
	require.Equal(t, "all", read(), "failed persistence must not publish the requested mode")
}

func TestSIWCReadableToolResultsSetting(t *testing.T) {
	h, db, path := newImagesSettingsHandler(t)
	const key = "siwc_readable_tool_results"
	read := func() bool {
		w := invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil)
		require.Equal(t, http.StatusOK, w.Code)
		var body map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		var value bool
		require.NoError(t, json.Unmarshal(body[key], &value))
		return value
	}
	require.False(t, read())
	for _, enabled := range []bool{true, false, true} {
		w := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{key: enabled})
		require.Equal(t, http.StatusOK, w.Code)
		require.Equal(t, enabled, read())
		config, err := db.GetSystemSettings(t.Context())
		require.NoError(t, err)
		require.Equal(t, enabled, config.SIWCReadableToolResults)
		proxy.ApplyRuntimeSettings(proxy.DefaultRuntimeSettings())
		proxy.ApplyRuntimeSettingsFromSystem(config)
		require.Equal(t, enabled, read())
	}
	w := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"site_name": "preserve SW settings"})
	require.Equal(t, http.StatusOK, w.Code)
	require.True(t, read())
	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer raw.Close()
	_, err = raw.Exec(`CREATE TRIGGER reject_readable_tools BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'write failed'); END`)
	require.NoError(t, err)
	w = invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{key: false})
	require.Equal(t, http.StatusInternalServerError, w.Code)
	require.True(t, read())
}
