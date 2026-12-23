package database

import (
	"context"
	"path/filepath"
	"testing"
)

func TestSQLiteForbiddenRetryMigrationDefaultsOn(test *testing.T) {
	databasePath := filepath.Join(test.TempDir(), "forbidden.db")
	db, err := New("sqlite", databasePath)
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { _ = db.Close() })
	if err := db.UpdateSystemSettings(context.Background(), &SystemSettings{SiteName: "existing installation", CodexImagesMainModel: "gpt-5.6-luna"}); err != nil {
		test.Fatal(err)
	}
	if _, err := db.conn.ExecContext(context.Background(), "ALTER TABLE system_settings DROP COLUMN forbidden_retry_disabled"); err != nil {
		test.Fatal(err)
	}
	if err := db.Close(); err != nil {
		test.Fatal(err)
	}
	db, err = New("sqlite", databasePath)
	if err != nil {
		test.Fatal(err)
	}
	settings, err := db.GetSystemSettings(context.Background())
	if err != nil {
		test.Fatal(err)
	}
	if settings.ForbiddenRetryDisabled || settings.SiteName != "existing installation" || settings.CodexImagesMainModel != "gpt-5.6-luna" {
		test.Fatal("migration changed existing settings or disabled 403 retries")
	}
	for _, enabled := range []bool{true, false} {
		settings.ForbiddenRetryDisabled = !enabled
		if err := db.UpdateSystemSettings(context.Background(), settings); err != nil {
			test.Fatal(err)
		}
		settings, err = db.GetSystemSettings(context.Background())
		if err != nil || settings.ForbiddenRetryDisabled == enabled || settings.CodexImagesMainModel != "gpt-5.6-luna" {
			test.Fatalf("persisted retry toggle != %t: %v", enabled, err)
		}
	}
}
