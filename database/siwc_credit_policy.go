package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Zero values preserve existing installations until an administrator applies
// the policy. This is separate from account-level permission to spend credits.
type SIWCCreditPolicyConfig struct {
	RequireFullQuota bool `json:"require_full_quota"`
}

// Read the short-lived two-switch format without retaining it in new writes.
// An explicitly supplied new false value takes precedence over legacy data.
func (cfg *SIWCCreditPolicyConfig) UnmarshalJSON(data []byte) error {
	var raw struct {
		RequireFullQuota *bool `json:"require_full_quota"`
		QuotaFirst       *bool `json:"quota_first"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	cfg.RequireFullQuota = false
	if raw.RequireFullQuota != nil {
		cfg.RequireFullQuota = *raw.RequireFullQuota
	} else if raw.QuotaFirst != nil {
		cfg.RequireFullQuota = *raw.QuotaFirst
	}
	return nil
}

// Administrator-only, bounded by the existing event_type/created_at index.
func (db *DB) LastAccountResetCredit(ctx context.Context, id int64) (string, error) {
	var at string
	err := db.conn.QueryRowContext(ctx, `SELECT CAST(created_at AS TEXT) FROM account_events WHERE event_type = 'reset_credit' AND created_at >= $1 AND account_id = $2 ORDER BY created_at DESC LIMIT 1`, time.Now().Add(-7*24*time.Hour), id).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return at, err
}

func (db *DB) LoadSIWCCreditPolicy(ctx context.Context) (SIWCCreditPolicyConfig, error) {
	var cfg SIWCCreditPolicyConfig
	var raw string
	err := db.conn.QueryRowContext(ctx, `SELECT COALESCE(siwc_credit_policy_config, '{}') FROM system_settings WHERE id = 1`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if raw == "" {
		raw = "{}"
	}
	err = json.Unmarshal([]byte(raw), &cfg)
	return cfg, err
}

func (db *DB) SaveSIWCCreditPolicy(ctx context.Context, cfg SIWCCreditPolicyConfig) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return db.withSQLiteWriteLock(ctx, func() error {
		if _, err := db.conn.ExecContext(ctx, `INSERT INTO system_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING`); err != nil {
			return err
		}
		_, err := db.conn.ExecContext(ctx, `UPDATE system_settings SET siwc_credit_policy_config = $1 WHERE id = 1`, string(raw))
		return err
	})
}
