package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// The existing model_proxy_disabled setting remains the single inference switch.
// New maintenance purposes default to enabled to preserve existing deployments.
type ProxyPurposePolicy struct {
	NativeRefresh   bool `json:"native_refresh"`
	SIWCRefresh     bool `json:"siwc_refresh"`
	Usage           bool `json:"usage"`
	PersonalCredits bool `json:"personal_credits"`
	Subscription    bool `json:"subscription"`
	Models          bool `json:"models"`
}

func DefaultProxyPurposePolicy() ProxyPurposePolicy {
	return ProxyPurposePolicy{NativeRefresh: true, SIWCRefresh: true, Usage: true, PersonalCredits: true, Subscription: true, Models: true}
}
func (db *DB) ensureProxyPurposeSchema(ctx context.Context) error {
	_, err := db.conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS proxy_purpose_policy (id INTEGER PRIMARY KEY, policy TEXT NOT NULL)`)
	return err
}
func (db *DB) GetProxyPurposePolicy(ctx context.Context) (ProxyPurposePolicy, error) {
	p := DefaultProxyPurposePolicy()
	var raw string
	err := db.conn.QueryRowContext(ctx, `SELECT policy FROM proxy_purpose_policy WHERE id=1`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	err = json.Unmarshal([]byte(raw), &p)
	if err == nil {
		var legacy struct {
			PersonalCredits *bool `json:"personal_credits"`
		}
		_ = json.Unmarshal([]byte(raw), &legacy)
		// Preserve the prior credit-setting egress when upgrading an older policy.
		if legacy.PersonalCredits == nil {
			p.PersonalCredits = p.Usage
		}
	}
	return p, err
}
func (db *DB) SetProxyPurposePolicy(ctx context.Context, p ProxyPurposePolicy) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return db.withSQLiteWriteLock(ctx, func() error {
		_, err := db.conn.ExecContext(ctx, `INSERT INTO proxy_purpose_policy(id,policy) VALUES(1,$1) ON CONFLICT(id) DO UPDATE SET policy=excluded.policy`, string(raw))
		return err
	})
}
