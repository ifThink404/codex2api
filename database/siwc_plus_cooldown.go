package database

import (
	"context"
	"encoding/json"
	"time"
)

// These non-secret fields live on the parent alongside the original 5h
// anchor. Never rewrite or decode tokens in a cooldown transition.
const (
	SIWCWindow5hEndKey      = "siwc_window_5h_end_ms"
	SIWCWindow7dStartKey    = "siwc_window_7d_start_ms"
	SIWCPlusShortStartKey   = "siwc_plus_short_start_ms"
	SIWCPlusCountedUntilKey = "siwc_plus_counted_until_ms"
	SIWCPlusWeeklyUntilKey  = "siwc_plus_weekly_until_ms"
)

type SIWCPlusLimitState struct {
	ShortStartMS    int64 `json:"siwc_plus_short_start_ms"`
	WindowEndMS     int64 `json:"siwc_window_5h_end_ms"`
	WeekStartMS     int64 `json:"siwc_window_7d_start_ms"`
	Streak          int   `json:"siwc_plus_limit_streak"`
	CountedUntilMS  int64 `json:"siwc_plus_counted_until_ms"`
	WeeklyUntilMS   int64 `json:"siwc_plus_weekly_until_ms"`
	ExplicitUntilMS int64 `json:"siwc_plus_explicit_until_ms"`
}

func (row *AccountRow) SIWCPlusLimitState() (p SIWCPlusLimitState) {
	p.WeekStartMS, _ = row.GetCredentialInt64(SIWCWindow7dStartKey)
	if p.WeekStartMS <= 0 {
		return SIWCPlusLimitState{}
	}
	p.WindowEndMS, _ = row.GetCredentialInt64(SIWCWindow5hEndKey)
	p.ShortStartMS, _ = row.GetCredentialInt64(SIWCPlusShortStartKey)
	p.ExplicitUntilMS, _ = row.GetCredentialInt64("siwc_plus_explicit_until_ms")
	if n, ok := row.GetCredentialInt64("siwc_plus_limit_streak"); ok && n > 0 && n <= MaxSIWCPlusWeeklyThreshold {
		p.Streak = int(n)
		p.CountedUntilMS, _ = row.GetCredentialInt64(SIWCPlusCountedUntilKey)
		p.WeeklyUntilMS, _ = row.GetCredentialInt64(SIWCPlusWeeklyUntilKey)
	}
	return p
}

// Save the deadline and its provenance in one UPDATE. On success, compare the
// exact previous deadline (or an already swept row) before clearing anything.
func (db *DB) SetSIWCPlusCooldown(ctx context.Context, id int64, reason string, until time.Time, state SIWCPlusLimitState) error {
	return db.writeSIWCPlusCooldown(ctx, id, reason, until, state, false)
}

func (db *DB) ClearSIWCPlusCooldown(ctx context.Context, id int64, reason string, until time.Time, state SIWCPlusLimitState) error {
	return db.writeSIWCPlusCooldown(ctx, id, reason, until, state, true)
}

func (db *DB) writeSIWCPlusCooldown(ctx context.Context, id int64, reason string, until time.Time, state SIWCPlusLimitState, clear bool) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	merge := `COALESCE(credentials, '{}'::jsonb) || $1::jsonb`
	if db.isSQLite() {
		merge = `json_patch(COALESCE(NULLIF(credentials, ''), '{}'), $1)`
	}
	assignment := `cooldown_reason=$3, cooldown_until=$4`
	where := `id=$2`
	args := []any{string(raw), id, reason, until}
	if clear {
		assignment = `cooldown_reason='', cooldown_until=NULL`
		if reason == "" {
			where += ` AND COALESCE(cooldown_reason,'')='' AND cooldown_until IS NULL`
			args = args[:2]
		} else {
			where += ` AND cooldown_reason=$3 AND cooldown_until=$4`
		}
	}
	return db.withSQLiteWriteLock(ctx, func() error {
		_, err := db.conn.ExecContext(ctx, `UPDATE accounts SET credentials=`+merge+`, `+assignment+`, updated_at=CURRENT_TIMESTAMP WHERE `+where, args...)
		return err
	})
}
