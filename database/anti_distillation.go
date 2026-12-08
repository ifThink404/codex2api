package database

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// GetAntiDistillationSettings reads the persisted anti-distillation toggle and JSON config.
// Missing rows or pre-migration schemas fail closed to disabled with default config.
func (db *DB) GetAntiDistillationSettings(ctx context.Context) (bool, string, error) {
	if db == nil || db.conn == nil {
		return false, "", nil
	}
	var enabled bool
	var configJSON string
	err := db.conn.QueryRowContext(ctx, `
		SELECT COALESCE(anti_distillation_enabled, false), COALESCE(anti_distillation_config, '')
		FROM system_settings
		WHERE id = 1
	`).Scan(&enabled, &configJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", nil
	}
	if err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "no such column") || strings.Contains(lower, "does not exist") {
			return false, "", nil
		}
		return false, "", err
	}
	return enabled, configJSON, nil
}

// UpdateAntiDistillationSettings persists the anti-distillation toggle and normalized JSON config.
func (db *DB) UpdateAntiDistillationSettings(ctx context.Context, enabled bool, configJSON string) error {
	if db == nil || db.conn == nil {
		return errors.New("database is nil")
	}
	_, err := db.conn.ExecContext(ctx, `
		INSERT INTO system_settings (id, anti_distillation_enabled, anti_distillation_config)
		VALUES (1, $1, $2)
		ON CONFLICT (id) DO UPDATE SET
			anti_distillation_enabled = EXCLUDED.anti_distillation_enabled,
			anti_distillation_config = EXCLUDED.anti_distillation_config
	`, enabled, strings.TrimSpace(configJSON))
	return err
}

// MutateAntiDistillationSettings atomically reads, transforms, and persists the
// anti-distillation settings inside a serialized transaction so overlapping
// partial updates from separate processes cannot clobber each other.
func (db *DB) MutateAntiDistillationSettings(
	ctx context.Context,
	mutate func(enabled bool, configJSON string) (bool, string, error),
) error {
	if db == nil || db.conn == nil {
		return errors.New("database is nil")
	}
	if mutate == nil {
		return errors.New("mutate callback is nil")
	}
	const maxAttempts = 8
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := db.mutateAntiDistillationSettingsOnce(ctx, mutate)
		if err == nil {
			return nil
		}
		lower := strings.ToLower(err.Error())
		if attempt+1 < maxAttempts && (strings.Contains(lower, "sqlite_busy") ||
			strings.Contains(lower, "database is locked") ||
			strings.Contains(lower, "deadlock")) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 15 * time.Millisecond):
				continue
			}
		}
		return err
	}
	return nil
}

func (db *DB) mutateAntiDistillationSettingsOnce(
	ctx context.Context,
	mutate func(enabled bool, configJSON string) (bool, string, error),
) error {
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var enabled bool
	var configJSON string
	if db.driver == "postgres" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO system_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING`); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `
			SELECT COALESCE(anti_distillation_enabled, false), COALESCE(anti_distillation_config, '')
			FROM system_settings
			WHERE id = 1
			FOR UPDATE
		`).Scan(&enabled, &configJSON)
	} else {
		// Acquire SQLite's write lock before reading so concurrent connections
		// cannot read the same snapshot and lose a partial field update.
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO system_settings (id) VALUES (1)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE system_settings SET id = id WHERE id = 1`); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `
			SELECT COALESCE(anti_distillation_enabled, false), COALESCE(anti_distillation_config, '')
			FROM system_settings
			WHERE id = 1
		`).Scan(&enabled, &configJSON)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	nextEnabled, nextJSON, err := mutate(enabled, configJSON)
	if err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO system_settings (id, anti_distillation_enabled, anti_distillation_config)
		VALUES (1, $1, $2)
		ON CONFLICT (id) DO UPDATE SET
			anti_distillation_enabled = EXCLUDED.anti_distillation_enabled,
			anti_distillation_config = EXCLUDED.anti_distillation_config
	`, nextEnabled, strings.TrimSpace(nextJSON)); err != nil {
		return err
	}
	return tx.Commit()
}
