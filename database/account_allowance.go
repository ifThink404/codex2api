package database

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// These estimates use the same local account_billed ledger as the account
// list's 7d cost. They are deliberately independent of official settlements.
type PlanAllowance struct {
	PlanType        string   `json:"plan_type"`
	AverageUSD      *float64 `json:"average_usd"`
	SeedUSD         *float64 `json:"seed_usd"`
	MeasuredSamples int64    `json:"measured_samples"`
	SampleCount     int64    `json:"sample_count"`
}

type PlanAllowanceSample struct {
	AccountID   int64   `json:"account_id"`
	PlanType    string  `json:"plan_type"`
	AmountUSD   float64 `json:"amount_usd"`
	ExhaustedAt int64   `json:"exhausted_at"`
	ResetAt     int64   `json:"reset_at"`
}

func NormalizeAllowancePlan(plan string) string {
	// Do not use the scheduler's plan normalization: pro and pro_lite have
	// different allowances even though they share scheduling capabilities.
	return strings.ToLower(strings.TrimSpace(plan))
}

func (db *DB) ensureAccountAllowanceSchema(ctx context.Context) error {
	_, err := db.conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS account_plan_allowance_seeds (
		plan_type VARCHAR(100) PRIMARY KEY, amount_usd DOUBLE PRECISION NOT NULL
	);
	CREATE TABLE IF NOT EXISTS account_plan_allowance_samples (
		account_id BIGINT NOT NULL, window_start BIGINT NOT NULL,
		reset_at BIGINT NOT NULL, plan_type VARCHAR(100) NOT NULL,
		amount_usd DOUBLE PRECISION NOT NULL, exhausted_at BIGINT NOT NULL,
		discarded BOOLEAN NOT NULL DEFAULT FALSE,
		PRIMARY KEY (account_id, window_start)
	);
	CREATE INDEX IF NOT EXISTS idx_allowance_sample_plan ON account_plan_allowance_samples(plan_type);
	CREATE INDEX IF NOT EXISTS idx_allowance_sample_recent ON account_plan_allowance_samples(exhausted_at);
	CREATE TABLE IF NOT EXISTS account_allowance_observation_clock (
		id INTEGER PRIMARY KEY, started_at BIGINT NOT NULL
	)`)
	return err
}

// Preserve observed history across restarts and log clears. Existing local
// usage supplies history immediately; new installs warm up from 1h to 24h.
// Idle hours remain in the denominator rather than averaging only busy hours.
func (db *DB) AccountAllowanceObservationStart(ctx context.Context, now time.Time) (time.Time, error) {
	var started int64
	err := db.conn.QueryRowContext(ctx, `SELECT started_at FROM account_allowance_observation_clock WHERE id=1`).Scan(&started)
	if err == nil {
		return time.Unix(started, 0), nil
	}
	if err != sql.ErrNoRows {
		return time.Time{}, err
	}
	epoch := "CAST(EXTRACT(EPOCH FROM created_at) AS BIGINT)"
	if db.isSQLite() {
		epoch = "CAST(strftime('%s', created_at) AS BIGINT)"
	}
	var oldest sql.NullInt64
	err = db.conn.QueryRowContext(ctx, `SELECT MIN(at) FROM (
		SELECT `+epoch+` AS at FROM (SELECT created_at FROM usage_logs ORDER BY created_at LIMIT 1) logs
		UNION ALL SELECT `+epoch+` AS at FROM (SELECT created_at FROM usage_metering ORDER BY created_at LIMIT 1) metering
		UNION ALL SELECT MIN(bucket_start) AS at FROM usage_account_hourly_rollups
	) history`).Scan(&oldest)
	if err != nil {
		return time.Time{}, err
	}
	started = now.Unix()
	if oldest.Valid && oldest.Int64 < started {
		started = oldest.Int64
	}
	err = db.withSQLiteWriteLock(ctx, func() error {
		_, err := db.conn.ExecContext(ctx, `INSERT INTO account_allowance_observation_clock(id,started_at)
			VALUES(1,$1) ON CONFLICT(id) DO NOTHING`, started)
		return err
	})
	if err != nil {
		return time.Time{}, err
	}
	if err := db.conn.QueryRowContext(ctx, `SELECT started_at FROM account_allowance_observation_clock WHERE id=1`).Scan(&started); err != nil {
		return time.Time{}, err
	}
	return time.Unix(started, 0), nil
}

// RecordPlanAllowanceExhaustion snapshots a long-window cost once. The caller
// must have an authoritative >=100% long-window observation, not merely a 429
// (a SIWC application limit or a 5h limit is not a plan exhaustion).
func (db *DB) RecordPlanAllowanceExhaustion(ctx context.Context, window AccountBillingWindow, plan string, observedAt time.Time) error {
	plan = NormalizeAllowancePlan(plan)
	resetAt := window.Start.Add(window.Duration)
	if window.Kind != AccountBillingWindowLong || window.AccountID <= 0 || window.Start.IsZero() ||
		window.Duration <= 0 || plan == "" || len(plan) > 100 || observedAt.Before(window.Start) || !observedAt.Before(resetAt) {
		return nil
	}
	var recorded int
	err := db.conn.QueryRowContext(ctx, `SELECT 1 FROM account_plan_allowance_samples
		WHERE account_id=$1 AND reset_at BETWEEN $2 AND $3 LIMIT 1`, window.AccountID,
		resetAt.Add(-accountBillingWindowResetTolerance).Unix(), resetAt.Add(accountBillingWindowResetTolerance).Unix()).Scan(&recorded)
	if err == nil {
		return nil // includes discarded cycles; repeated probes stay cheap
	}
	if err != sql.ErrNoRows {
		return err
	}
	amount, err := db.GetAccountBilledWindow(ctx, window)
	if err != nil {
		return err
	}
	if amount <= 0 || math.IsNaN(amount) || math.IsInf(amount, 0) {
		// Unknown / unmetered accounts must not lower the plan average to zero.
		return nil
	}
	states, err := db.loadAccountBillingWindowStates(ctx, db.conn, []AccountBillingWindow{window})
	if err != nil {
		return err
	}
	state, ok := states[AccountBillingWindowKey{AccountID: window.AccountID, Kind: window.Kind}]
	if !ok {
		return nil
	}
	anchor := time.Unix(0, state.AnchorStart)
	canonicalReset := anchor.Add(time.Duration(state.WindowSeconds) * time.Second)
	if math.Abs(canonicalReset.Sub(resetAt).Seconds()) > accountBillingWindowResetTolerance.Seconds() {
		return nil // a newer billing window has already replaced this observation
	}
	return db.withSQLiteWriteLock(ctx, func() error {
		tx, err := db.conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if !db.isSQLite() {
			// Serialize different instances observing the same account, including
			// reset-time jitter/duration corrections around the unique anchor.
			var id int64
			if err := tx.QueryRowContext(ctx, `SELECT id FROM accounts WHERE id=$1 FOR UPDATE`, window.AccountID).Scan(&id); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO account_plan_allowance_samples
			(account_id,window_start,reset_at,plan_type,amount_usd,exhausted_at)
			SELECT $1,$2,$3,$4,$5,$6 WHERE NOT EXISTS (
				SELECT 1 FROM account_plan_allowance_samples
				WHERE account_id=$1 AND reset_at BETWEEN $7 AND $8
			) ON CONFLICT(account_id,window_start) DO NOTHING`,
			window.AccountID, anchor.Unix(), canonicalReset.Unix(), plan, amount, observedAt.Unix(),
			canonicalReset.Add(-accountBillingWindowResetTolerance).Unix(), canonicalReset.Add(accountBillingWindowResetTolerance).Unix())
		if err != nil {
			return err
		}
		return tx.Commit()
	})
}

// A seed is exactly one sample. Editing it replaces that sample; clearing it
// removes only the seed and never deletes the measured exhaustion history.
func (db *DB) SetPlanAllowanceSeeds(ctx context.Context, seeds map[string]*float64) error {
	if len(seeds) > 100 {
		return fmt.Errorf("最多设置 100 种套餐")
	}
	normalized := make(map[string]*float64, len(seeds))
	for key, amount := range seeds {
		plan := NormalizeAllowancePlan(key)
		if plan == "" || len(plan) > 100 {
			return fmt.Errorf("套餐名称无效")
		}
		if _, exists := normalized[plan]; exists {
			return fmt.Errorf("套餐名称重复")
		}
		if amount != nil && (math.IsNaN(*amount) || math.IsInf(*amount, 0) || *amount <= 0 || *amount > 1e9) {
			return fmt.Errorf("首次额度须大于 0 且不超过 1,000,000,000 美元，留空可移除")
		}
		normalized[plan] = amount
	}
	return db.withSQLiteWriteLock(ctx, func() error {
		tx, err := db.conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		keys := make([]string, 0, len(normalized))
		for key := range normalized {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if amount := normalized[key]; amount != nil {
				_, err = tx.ExecContext(ctx, `INSERT INTO account_plan_allowance_seeds(plan_type,amount_usd)
					VALUES($1,$2) ON CONFLICT(plan_type) DO UPDATE SET amount_usd=excluded.amount_usd`, key, *amount)
			} else {
				_, err = tx.ExecContext(ctx, `DELETE FROM account_plan_allowance_seeds WHERE plan_type=$1`, key)
			}
			if err != nil {
				return err
			}
		}
		return tx.Commit()
	})
}

func (db *DB) GetPlanAllowances(ctx context.Context) ([]PlanAllowance, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT plan_type, SUM(amount_usd), COUNT(*),
		SUM(CASE WHEN source='measured' THEN 1 ELSE 0 END), MAX(CASE WHEN source='seed' THEN amount_usd ELSE NULL END)
		FROM (SELECT plan_type,amount_usd,'measured' AS source FROM account_plan_allowance_samples WHERE discarded=FALSE
			UNION ALL SELECT plan_type,amount_usd,'seed' AS source FROM account_plan_allowance_seeds) samples
		GROUP BY plan_type ORDER BY plan_type`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []PlanAllowance{}
	for rows.Next() {
		var plan PlanAllowance
		var total float64
		var seed sql.NullFloat64
		if err := rows.Scan(&plan.PlanType, &total, &plan.SampleCount, &plan.MeasuredSamples, &seed); err != nil {
			return nil, err
		}
		average := total / float64(plan.SampleCount)
		plan.AverageUSD = &average
		if seed.Valid {
			plan.SeedUSD = &seed.Float64
		}
		result = append(result, plan)
	}
	return result, rows.Err()
}

func (db *DB) RecentPlanAllowanceSamples(ctx context.Context) ([]PlanAllowanceSample, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT account_id,plan_type,amount_usd,exhausted_at,reset_at
		FROM account_plan_allowance_samples WHERE discarded=FALSE ORDER BY exhausted_at DESC,account_id LIMIT 30`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []PlanAllowanceSample{}
	for rows.Next() {
		var item PlanAllowanceSample
		if err := rows.Scan(&item.AccountID, &item.PlanType, &item.AmountUSD, &item.ExhaustedAt, &item.ResetAt); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

// Keep the cycle identities as tombstones: a still-exhausted account must not
// immediately repopulate the cleared average at the next usage probe.
func (db *DB) ClearPlanAllowance(ctx context.Context, plan string) error {
	plan = NormalizeAllowancePlan(plan)
	if plan == "" || len(plan) > 100 {
		return fmt.Errorf("套餐名称无效")
	}
	return db.withSQLiteWriteLock(ctx, func() error {
		tx, err := db.conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `UPDATE account_plan_allowance_samples SET discarded=TRUE WHERE plan_type=$1`, plan); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM account_plan_allowance_seeds WHERE plan_type=$1`, plan); err != nil {
			return err
		}
		return tx.Commit()
	})
}
