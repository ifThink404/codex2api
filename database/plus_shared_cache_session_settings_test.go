package database

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPlusSharedCacheSessionSettingsSQLiteDefaultPersistAndMigration(t *testing.T) {
	ctx := context.Background()
	databasePath := filepath.Join(t.TempDir(), "plus-shared-cache.db")
	db, err := New("sqlite", databasePath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	_, err = db.conn.ExecContext(ctx, "INSERT INTO system_settings (id) VALUES (1)")
	require.NoError(t, err)
	settings, err := db.GetSystemSettings(ctx)
	require.NoError(t, err)
	require.NotNil(t, settings)
	require.False(t, settings.PlusSharedCacheSessionEnabled, "fresh install must default off")

	_, err = db.conn.ExecContext(ctx, "UPDATE system_settings SET plus_shared_cache_session_enabled = NULL WHERE id = 1")
	require.NoError(t, err)
	settings, err = db.GetSystemSettings(ctx)
	require.NoError(t, err)
	require.False(t, settings.PlusSharedCacheSessionEnabled, "NULL must read as false")

	settings.PlusSharedCacheSessionEnabled = true
	settings.SiteName = "existing installation"
	require.NoError(t, db.UpdateSystemSettings(ctx, settings))
	saved, err := db.GetSystemSettings(ctx)
	require.NoError(t, err)
	require.True(t, saved.PlusSharedCacheSessionEnabled)

	// Simulate an upgrade from a database without the column: migration adds it defaulting off.
	_, err = db.conn.ExecContext(ctx, "ALTER TABLE system_settings DROP COLUMN plus_shared_cache_session_enabled")
	require.NoError(t, err)
	require.NoError(t, db.Close())

	db, err = New("sqlite", databasePath)
	require.NoError(t, err)
	migrated, err := db.GetSystemSettings(ctx)
	require.NoError(t, err)
	require.NotNil(t, migrated)
	require.False(t, migrated.PlusSharedCacheSessionEnabled)
	require.Equal(t, "existing installation", migrated.SiteName)
}
