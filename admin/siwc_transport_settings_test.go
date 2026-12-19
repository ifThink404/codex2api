package admin

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestSIWCTransportSettingsPersistValidateAndRollback(t *testing.T) {
	for _, tc := range []struct {
		field            string
		initial, maximum int
	}{
		{"siwc_http_max_connections", 6144, 16384},
		{"siwc_ws_handshake_max_connections", 512, 2048},
		{"siwc_transport_queue_timeout_seconds", 5, 300},
		{"siwc_warmup_concurrency", 3, 10000},
		{"siwc_warmup_minutes", 30, 1440},
		{"request_interval_ms", 1000, 60000},
	} {
		t.Run(tc.field, func(t *testing.T) {
			h, db, path := newImagesSettingsHandler(t)
			read := func() int {
				response := invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil)
				require.Equal(t, 200, response.Code)
				var body map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
				var value int
				require.NoError(t, json.Unmarshal(body[tc.field], &value))
				return value
			}
			require.Equal(t, tc.initial, read())
			for _, value := range []int{1, tc.maximum} {
				response := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{tc.field: value})
				require.Equal(t, 200, response.Code)
				saved, err := db.GetSystemSettings(t.Context())
				require.NoError(t, err)
				proxy.ApplyRuntimeSettings(proxy.DefaultRuntimeSettings())
				proxy.ApplyRuntimeSettingsFromSystem(saved)
				require.Equal(t, value, read())
			}
			for _, value := range []any{0, tc.maximum + 1, 1.5, "512"} {
				response := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{tc.field: value})
				require.Equal(t, 400, response.Code)
				require.Equal(t, tc.maximum, read())
			}
			response := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"site_name": "unchanged transport settings"})
			require.Equal(t, 200, response.Code)
			require.Equal(t, tc.maximum, read())
			raw, err := sql.Open("sqlite", path)
			require.NoError(t, err)
			defer raw.Close()
			_, err = raw.Exec(`CREATE TRIGGER reject_siwc_transport BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'forced write failure'); END`)
			require.NoError(t, err)
			response = invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{tc.field: tc.initial})
			require.Equal(t, 500, response.Code)
			require.Equal(t, tc.maximum, read(), "failed persistence must not publish a new transport limit")
		})
	}
}
