package database

import (
	"context"
	"database/sql"
	"errors"
	"hash/maphash"
	"time"
)

type usageTurnElection struct {
	scope string
	first string
}

var usageTurnCacheSeed = maphash.MakeSeed()

// Tracking starts at installation, not process startup: an in-flight turn from
// before this migration must never become a new turn after an upgrade/restart.
func (db *DB) ensureUsageTurnStarts(ctx context.Context) error {
	for _, ddl := range []string{
		`CREATE TABLE IF NOT EXISTS usage_turn_tracking (id INTEGER PRIMARY KEY, enabled_at_ms BIGINT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS usage_turn_starts (scope TEXT PRIMARY KEY, first_request TEXT NOT NULL, observed_at_ms BIGINT NOT NULL)`,
	} {
		if _, err := db.conn.ExecContext(ctx, ddl); err != nil {
			return err
		}
	}
	_, err := db.conn.ExecContext(ctx, `INSERT INTO usage_turn_tracking(id, enabled_at_ms) VALUES (1, $1) ON CONFLICT(id) DO NOTHING`, time.Now().UnixMilli())
	return err
}

// ObserveUsageTurnStart elects one logical ingress request, independently of
// completion order, account selection, retries and usage-log batch flushing.
// Empty first_request is a tombstone: we first saw this turn in progress.
func (db *DB) ObserveUsageTurnStart(ctx context.Context, scope, requestID string, startedAt time.Time, directUser bool) (*bool, error) {
	first, known, err := db.LookupUsageTurnStart(ctx, scope, requestID, startedAt)
	if known || err != nil {
		return first, err
	}
	return db.ElectUsageTurnStart(ctx, scope, requestID, directUser)
}

// LookupUsageTurnStart distinguishes an unseen turn from one first observed in
// progress. Only committed, immutable rows are cached; collisions go to SQL.
func (db *DB) LookupUsageTurnStart(ctx context.Context, scope, requestID string, startedAt time.Time) (*bool, bool, error) {
	if scope == "" || requestID == "" || startedAt.IsZero() {
		return nil, true, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	enabledAt := db.usageTurnEnabledAt.Load()
	if enabledAt == 0 {
		if err := db.conn.QueryRowContext(ctx, `SELECT enabled_at_ms FROM usage_turn_tracking WHERE id=1`).Scan(&enabledAt); err != nil {
			return nil, false, err
		}
		db.usageTurnEnabledAt.Store(enabledAt)
	}
	if startedAt.UnixMilli() < enabledAt {
		return nil, true, nil
	}
	index := maphash.String(usageTurnCacheSeed, scope) % uint64(len(db.usageTurnStarts))
	if entry := db.usageTurnStarts[index].Load(); entry != nil && entry.scope == scope {
		return usageTurnFirst(entry.first, requestID), true, nil
	}
	return db.readUsageTurnStart(ctx, scope, requestID)
}

func (db *DB) readUsageTurnStart(ctx context.Context, scope, requestID string) (*bool, bool, error) {
	var first string
	err := db.conn.QueryRowContext(ctx, `SELECT first_request FROM usage_turn_starts WHERE scope=$1`, scope).Scan(&first)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	index := maphash.String(usageTurnCacheSeed, scope) % uint64(len(db.usageTurnStarts))
	db.usageTurnStarts[index].Store(&usageTurnElection{scope: scope, first: first})
	return usageTurnFirst(first, requestID), true, nil
}

// ElectUsageTurnStart completes a miss from LookupUsageTurnStart. Always read
// the winning row: another instance may have won while input was classified.
func (db *DB) ElectUsageTurnStart(ctx context.Context, scope, requestID string, directUser bool) (*bool, error) {
	candidate := ""
	if directUser {
		candidate = requestID
	}
	err := db.withSQLiteWriteLock(ctx, func() error {
		_, err := db.conn.ExecContext(ctx, `INSERT INTO usage_turn_starts(scope, first_request, observed_at_ms) VALUES ($1,$2,$3) ON CONFLICT(scope) DO NOTHING`, scope, candidate, time.Now().UnixMilli())
		return err
	})
	if err != nil {
		return nil, err
	}
	first, _, err := db.readUsageTurnStart(ctx, scope, requestID)
	return first, err
}

func usageTurnFirst(first, requestID string) *bool {
	if first == "" {
		return nil
	}
	value := first == requestID
	return &value
}

func cloneUsageBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}
