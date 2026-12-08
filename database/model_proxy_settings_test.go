package database

import (
	"github.com/stretchr/testify/require"
	"path/filepath"
	"testing"
)

func TestModelProxySettingsPersistAndMigrate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "model-proxy.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.conn.ExecContext(t.Context(), "INSERT INTO system_settings (id) VALUES (1)")
	require.NoError(t, err)
	settings, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.False(t, settings.ModelProxyDisabled, "default must preserve proxy use")
	for _, disabled := range []bool{true, false, true} {
		settings.ModelProxyDisabled = disabled
		settings.SiteName = "proxy-policy-test"
		require.NoError(t, db.UpdateSystemSettings(t.Context(), settings))
		settings, err = db.GetSystemSettings(t.Context())
		require.NoError(t, err)
		require.Equal(t, disabled, settings.ModelProxyDisabled)
	}
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	settings, err = db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.True(t, settings.ModelProxyDisabled, "restart must retain the switch")
	_, err = db.conn.ExecContext(t.Context(), "ALTER TABLE system_settings DROP COLUMN model_proxy_disabled")
	require.NoError(t, err)
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	settings, err = db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.False(t, settings.ModelProxyDisabled, "old databases migrate to proxy enabled")
	require.Equal(t, "proxy-policy-test", settings.SiteName)
}
