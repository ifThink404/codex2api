package database

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Reserve before OAuth I/O; RT rotation, log clearing and restart do not reset
// this account-level window. The atomic upsert also arbitrates shared instances.
func (db *DB) ClaimCodexAccessDeniedRefresh(ctx context.Context, id int64, now time.Time) (bool, time.Time, error) {
	at := now.UnixMilli()
	var claimed bool
	var previous int64
	err := db.withSQLiteWriteLock(ctx, func() error {
		err := db.conn.QueryRowContext(ctx, `INSERT INTO codex_access_denied_refresh(account_id,attempted_at,result)
		 VALUES($1,$2,'started') ON CONFLICT(account_id) DO UPDATE SET attempted_at=$2,result='started'
		 WHERE codex_access_denied_refresh.attempted_at <= $3 RETURNING attempted_at`, id, at, at-3600000).Scan(&previous)
		if errors.Is(err, sql.ErrNoRows) {
			return db.conn.QueryRowContext(ctx, `SELECT attempted_at FROM codex_access_denied_refresh WHERE account_id=$1`, id).Scan(&previous)
		}
		claimed = err == nil
		return err
	})
	return claimed, time.UnixMilli(previous + 3600000), err
}

// Application-owned result codes only; never store token endpoint responses.
func (db *DB) FinishCodexAccessDeniedRefresh(ctx context.Context, id int64, next time.Time, success bool) error {
	result := "failed"
	if success {
		result = "succeeded"
	}
	return db.withSQLiteWriteLock(ctx, func() error {
		_, err := db.conn.ExecContext(ctx, `UPDATE codex_access_denied_refresh SET result=$1 WHERE account_id=$2 AND attempted_at=$3`, result, id, next.UnixMilli()-3600000)
		return err
	})
}
