package database

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCIdleSettingsPersistAndMigrate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "siwc-idle.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.conn.ExecContext(t.Context(), "INSERT INTO system_settings (id) VALUES (1)")
	require.NoError(t, err)
	settings, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.Equal(t, 900, settings.SIWCWSIdleTimeoutSeconds)
	require.Equal(t, 256, settings.SIWCWSMaxConnections)
	require.Equal(t, 2048, settings.SIWCHistorySpillMaxMiB)
	require.Equal(t, 15, settings.SIWCWSMaxPayloadMiB)
	require.Equal(t, 1000, settings.SIWCCompactionFallbackTokens)
	require.Equal(t, 6144, settings.SIWCHTTPMaxConnections)
	require.Equal(t, 512, settings.SIWCWSHandshakeMaxConnections)
	require.Equal(t, 5, settings.SIWCTransportQueueTimeoutSeconds)
	require.Equal(t, 2000, settings.SIWCDispatchWaitMaxMS)
	require.Equal(t, 3, settings.SIWCWarmupConcurrency)
	require.Equal(t, 30, settings.SIWCWarmupMinutes)
	require.Equal(t, 1000, settings.RequestIntervalMS)
	require.False(t, settings.RequestIntervalEnabled)
	settings.RequestIntervalEnabled = true
	settings.RequestIntervalMS = 1250
	settings.SIWCWarmupConcurrency = 7
	settings.SIWCWarmupMinutes = 45
	settings.SIWCHTTPMaxConnections = 8192
	settings.SIWCWSHandshakeMaxConnections = 128
	settings.SIWCTransportQueueTimeoutSeconds = 15
	settings.SIWCDispatchWaitMaxMS = 2500
	settings.SIWCWSMaxPayloadMiB = 8
	settings.SIWCCompactionFallbackTokens = 18436
	settings.SIWCWSIdleTimeoutSeconds = 1800
	settings.SIWCWSMaxConnections = 1024
	settings.SIWCHistorySpillMaxMiB = 4096
	settings.SiteName = "siwc-idle-test"
	require.NoError(t, db.UpdateSystemSettings(t.Context(), settings))
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	settings, err = db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.Equal(t, 8, settings.SIWCWSMaxPayloadMiB)
	require.Equal(t, 8192, settings.SIWCHTTPMaxConnections)
	require.Equal(t, 7, settings.SIWCWarmupConcurrency)
	require.Equal(t, 1250, settings.RequestIntervalMS)
	require.True(t, settings.RequestIntervalEnabled)
	require.Equal(t, 45, settings.SIWCWarmupMinutes)
	require.Equal(t, 128, settings.SIWCWSHandshakeMaxConnections)
	require.Equal(t, 15, settings.SIWCTransportQueueTimeoutSeconds)
	require.Equal(t, 2500, settings.SIWCDispatchWaitMaxMS)
	require.Equal(t, 1800, settings.SIWCWSIdleTimeoutSeconds)
	require.Equal(t, 1024, settings.SIWCWSMaxConnections)
	require.Equal(t, 4096, settings.SIWCHistorySpillMaxMiB)
	require.Equal(t, 18436, settings.SIWCCompactionFallbackTokens)
	_, err = db.conn.ExecContext(t.Context(), "ALTER TABLE system_settings DROP COLUMN siwc_ws_max_payload_mib")
	require.NoError(t, err)
	for _, column := range []string{"siwc_compaction_fallback_tokens", "siwc_http_max_connections", "siwc_ws_handshake_max_connections", "siwc_transport_queue_timeout_seconds", "siwc_dispatch_wait_max_ms", "siwc_warmup_concurrency", "siwc_warmup_minutes", "request_interval_enabled", "request_interval_ms"} {
		_, err = db.conn.ExecContext(t.Context(), "ALTER TABLE system_settings DROP COLUMN "+column)
		require.NoError(t, err)
	}
	require.NoError(t, err)
	_, err = db.conn.ExecContext(t.Context(), "ALTER TABLE system_settings DROP COLUMN siwc_ws_idle_timeout_seconds")
	require.NoError(t, err)
	_, err = db.conn.ExecContext(t.Context(), "ALTER TABLE system_settings DROP COLUMN siwc_ws_max_connections")
	require.NoError(t, err)
	_, err = db.conn.ExecContext(t.Context(), "ALTER TABLE system_settings DROP COLUMN siwc_history_spill_max_mib")
	require.NoError(t, err)
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	settings, err = db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.Equal(t, 900, settings.SIWCWSIdleTimeoutSeconds, "existing installations migrate to 15 minutes")
	require.Equal(t, 256, settings.SIWCWSMaxConnections)
	require.Equal(t, 2048, settings.SIWCHistorySpillMaxMiB, "existing installations migrate to the requested 2 GiB budget")
	require.Equal(t, 15, settings.SIWCWSMaxPayloadMiB, "existing installations migrate to the supported 15 MiB threshold")
	require.Equal(t, 1000, settings.SIWCCompactionFallbackTokens, "upgrade retains the original SW trigger")
	require.Equal(t, 6144, settings.SIWCHTTPMaxConnections)
	require.Equal(t, 512, settings.SIWCWSHandshakeMaxConnections)
	require.Equal(t, 5, settings.SIWCTransportQueueTimeoutSeconds)
	require.Equal(t, 2000, settings.SIWCDispatchWaitMaxMS)
	require.Equal(t, 3, settings.SIWCWarmupConcurrency)
	require.Equal(t, 30, settings.SIWCWarmupMinutes)
	require.Equal(t, 1000, settings.RequestIntervalMS)
	require.False(t, settings.RequestIntervalEnabled)
	require.Equal(t, "siwc-idle-test", settings.SiteName)
}
