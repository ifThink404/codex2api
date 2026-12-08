package database

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

func (db *DB) ensureRefreshPolicySchema(ctx context.Context) error {
	// The old credential_refresh_policy/attempts tables are deliberately no
	// longer read. Existing paused budgets cannot block upgraded installations.
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS credential_refresh_retries (scope TEXT PRIMARY KEY, retry_after BIGINT NOT NULL, authorization_invalid BOOLEAN NOT NULL DEFAULT FALSE)`,
		`CREATE TABLE IF NOT EXISTS subscription_import_checks (account_id BIGINT PRIMARY KEY, attempted_at BIGINT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS codex_access_denied_refresh (account_id BIGINT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE, attempted_at BIGINT NOT NULL, result TEXT NOT NULL DEFAULT 'started')`,
	} {
		if _, err := db.conn.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// Consulted only under the refresh lease, never by ordinary dispatch.
func (db *DB) CredentialRefreshRetry(ctx context.Context, scope string) (time.Time, bool, error) {
	var at int64
	var terminal bool
	err := db.conn.QueryRowContext(ctx, `SELECT retry_after,authorization_invalid FROM credential_refresh_retries WHERE scope=$1`, scope).Scan(&at, &terminal)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	return time.UnixMilli(at), terminal, err
}

func (db *DB) SetCredentialRefreshRetry(ctx context.Context, scope string, at time.Time, terminal bool) error {
	return db.withSQLiteWriteLock(ctx, func() error {
		_, err := db.conn.ExecContext(ctx, `INSERT INTO credential_refresh_retries(scope,retry_after,authorization_invalid) VALUES($1,$2,$3)
		ON CONFLICT(scope) DO UPDATE SET retry_after=$2,authorization_invalid=$3`, scope, at.UnixMilli(), terminal)
		return err
	})
}

func (db *DB) ClearCredentialRefreshRetry(ctx context.Context, scope string) error {
	return db.withSQLiteWriteLock(ctx, func() error {
		_, err := db.conn.ExecContext(ctx, `DELETE FROM credential_refresh_retries WHERE scope=$1`, scope)
		return err
	})
}

// Imports are allowed one attempt per stored account, even when it fails.
func (db *DB) ClaimSubscriptionImportCheck(ctx context.Context, id int64) (bool, error) {
	var claimed bool
	err := db.withSQLiteWriteLock(ctx, func() error {
		r, err := db.conn.ExecContext(ctx, `INSERT INTO subscription_import_checks(account_id,attempted_at) VALUES($1,$2) ON CONFLICT(account_id) DO NOTHING`, id, time.Now().Unix())
		if err != nil {
			return err
		}
		n, err := r.RowsAffected()
		claimed = n == 1
		return err
	})
	return claimed, err
}
