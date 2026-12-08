package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Independent of usage logs, credential rotation and editable agent settings.
// FirstUsedAtMS=-1 means legacy/unknown history, not a never-used authorization.
type SIWCAgentWarmupState struct {
	FirstUsedAtMS int64
	Pending       bool
	UntilMS       int64
	Revision      int64
}

// Read only lifecycle fields when an optimistic write observes a newer reset.
func (db *DB) GetSIWCAgentWarmup(ctx context.Context, accountID int64, id string) (SIWCAgentWarmupState, error) {
	var state SIWCAgentWarmupState
	err := db.conn.QueryRowContext(ctx, `SELECT first_used_at_ms,warmup_pending,warmup_until_ms,warmup_revision
		FROM siwc_accounts WHERE account_id=$1 AND registration_id=$2`, accountID, id).
		Scan(&state.FirstUsedAtMS, &state.Pending, &state.UntilMS, &state.Revision)
	return state, err
}

// Caller locks the parent rows and updates enabled in the same transaction.
// Persist pending warmup before enable is visible to reloads or other workers.
// The old enabled value makes repeated enable requests idempotent.
func (db *DB) armSIWCReenabledAccounts(ctx context.Context, tx *sql.Tx, ids []int64) error {
	placeholders := dbPlaceholders(db.isSQLite(), 1, len(ids))
	_, err := tx.ExecContext(ctx, `UPDATE siwc_accounts SET
		warmup_pending=TRUE,warmup_until_ms=0,warmup_revision=warmup_revision+1
		WHERE account_id IN (SELECT id FROM accounts WHERE enabled=FALSE AND id IN (`+
		strings.Join(placeholders, ",")+`))`, argsFromInt64s(ids)...)
	return err
}

func (db *DB) ensureSIWCWarmupSchema(ctx context.Context) error {
	for _, column := range []struct{ name, definition string }{
		{"first_used_at_ms", "BIGINT NOT NULL DEFAULT -1"},
		{"warmup_pending", "BOOLEAN NOT NULL DEFAULT FALSE"},
		{"warmup_until_ms", "BIGINT NOT NULL DEFAULT 0"},
		{"warmup_revision", "BIGINT NOT NULL DEFAULT 0"},
	} {
		if db.isSQLite() {
			if err := db.ensureSQLiteColumn(ctx, "siwc_accounts", column.name, column.definition); err != nil {
				return err
			}
		} else if _, err := db.conn.ExecContext(ctx, "ALTER TABLE siwc_accounts ADD COLUMN IF NOT EXISTS "+column.name+" "+column.definition); err != nil {
			return err
		}
	}
	return nil
}

// Only lifecycle transitions write here, never ordinary request completions.
// Credential revisions and model/settings updates cannot overwrite this state.
func (db *DB) SaveSIWCAgentWarmup(ctx context.Context, accountID int64, id string, state SIWCAgentWarmupState) (SIWCAgentWarmupState, error) {
	var saved SIWCAgentWarmupState
	err := db.withSQLiteWriteLock(ctx, func() error {
		return db.conn.QueryRowContext(ctx, `UPDATE siwc_accounts SET
			first_used_at_ms=CASE WHEN first_used_at_ms=0 THEN $3 ELSE first_used_at_ms END,
			warmup_pending=$4,warmup_until_ms=$5,warmup_revision=warmup_revision+1
			WHERE account_id=$1 AND registration_id=$2
			RETURNING first_used_at_ms,warmup_pending,warmup_until_ms,warmup_revision`,
			accountID, id, state.FirstUsedAtMS, state.Pending, state.UntilMS).
			Scan(&saved.FirstUsedAtMS, &saved.Pending, &saved.UntilMS, &saved.Revision)
	})
	return saved, err
}

// Recovery writes outside the runtime pool lock. A newer admission/reset must
// win over a delayed recovery write, including one from a removed registration.
func (db *DB) SaveSIWCAgentWarmupIfUnchanged(ctx context.Context, accountID int64, id string, state SIWCAgentWarmupState) (SIWCAgentWarmupState, bool, error) {
	var saved SIWCAgentWarmupState
	err := db.withSQLiteWriteLock(ctx, func() error {
		return db.conn.QueryRowContext(ctx, `UPDATE siwc_accounts SET
			first_used_at_ms=CASE WHEN first_used_at_ms=0 THEN $3 ELSE first_used_at_ms END,
			warmup_pending=$4,warmup_until_ms=$5,warmup_revision=warmup_revision+1
			WHERE account_id=$1 AND registration_id=$2 AND warmup_revision=$6
			RETURNING first_used_at_ms,warmup_pending,warmup_until_ms,warmup_revision`,
			accountID, id, state.FirstUsedAtMS, state.Pending, state.UntilMS, state.Revision).
			Scan(&saved.FirstUsedAtMS, &saved.Pending, &saved.UntilMS, &saved.Revision)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return saved, false, nil
	}
	return saved, err == nil, err
}

// A manual parent reset arms all children atomically, including disabled ones.
func (db *DB) ArmSIWCAccountWarmup(ctx context.Context, accountID int64) (map[string]SIWCAgentWarmupState, error) {
	states := make(map[string]SIWCAgentWarmupState)
	err := db.withSQLiteWriteLock(ctx, func() error {
		rows, err := db.conn.QueryContext(ctx, `UPDATE siwc_accounts SET warmup_pending=TRUE,warmup_until_ms=0,warmup_revision=warmup_revision+1
			WHERE account_id=$1 RETURNING registration_id,first_used_at_ms,warmup_pending,warmup_until_ms,warmup_revision`, accountID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var state SIWCAgentWarmupState
			if err := rows.Scan(&id, &state.FirstUsedAtMS, &state.Pending, &state.UntilMS, &state.Revision); err != nil {
				return fmt.Errorf("read warmup state: %w", err)
			}
			states[id] = state
		}
		return rows.Err()
	})
	return states, err
}
