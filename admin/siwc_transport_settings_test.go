package admin

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/codex2api/auth"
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
		{"siwc_plus_cooldown_minutes", 240, 10080},
		{"siwc_plus_weekly_threshold", 2, 10080},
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

func TestSIWCPlusSettingsPublishOnlyAfterCommit(t *testing.T) {
	h, db, path := newImagesSettingsHandler(t)
	set := func(payload map[string]any, code int) {
		t.Helper()
		resp := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, payload)
		require.Equal(t, code, resp.Code)
	}
	now := time.Now().Truncate(time.Second)
	check := func(want time.Duration) {
		t.Helper()
		a := &auth.Account{PlanType: "plus"}
		h.store.NoteSIWCRequestStart(a, now)
		require.Equal(t, now.Add(want), a.SIWCUsageLimitUntil(now, time.Time{}))
	}
	check(4 * time.Hour)
	set(map[string]any{"siwc_plus_cooldown_minutes": 105, "siwc_plus_weekly_threshold": 3}, http.StatusOK)
	check(105 * time.Minute)
	set(map[string]any{"siwc_plus_weekly_threshold": 1}, http.StatusOK)
	check(7 * 24 * time.Hour)
	set(map[string]any{"siwc_plus_weekly_threshold": 2}, http.StatusOK)
	check(105 * time.Minute)
	saved, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.Equal(t, 105, saved.SIWCPlusCooldownMinutes)
	require.Equal(t, 2, saved.SIWCPlusWeeklyThreshold)
	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer raw.Close()
	_, err = raw.Exec(`CREATE TRIGGER reject_plus BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'mock write failure'); END`)
	require.NoError(t, err)
	set(map[string]any{"siwc_plus_cooldown_minutes": 45, "siwc_plus_weekly_threshold": 1}, http.StatusInternalServerError)
	check(105 * time.Minute)
}
