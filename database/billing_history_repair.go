package database

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"math"
	"time"
)

// Versioned, resumable correction of archived period totals. Live metering is
// deliberately excluded: it is already read with exact timestamps by the
// normal billing query. Hourly facts retain the prices paid at the time.
const billingHistoryRepairVersion = 1

const billingHistoryPendingQuery = `SELECT account_id,window_kind FROM usage_account_billing_window_states WHERE history_repair_version=0 ORDER BY account_id,window_kind LIMIT 8`

const billingHistorySourceQuery = `SELECT COUNT(*),
	COALESCE(SUM(CASE WHEN bucket_start >= $4 AND bucket_start < $5 THEN account_billed ELSE 0 END),0),
	COALESCE(SUM(CASE WHEN bucket_start < $4 OR bucket_start >= $5 THEN ABS(account_billed) ELSE 0 END),0),
	COALESCE(MIN(account_billed),0)
	FROM usage_account_hourly_rollups WHERE account_id=$1 AND bucket_start >= $2 AND bucket_start < $3 AND status_code<>499`

func (db *DB) ensureBillingHistoryRepairSchema(ctx context.Context) error {
	if db.isSQLite() {
		if err := db.ensureSQLiteColumn(ctx, "usage_account_billing_window_states", "history_repair_version", "INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
	} else if _, err := db.conn.ExecContext(ctx, `ALTER TABLE usage_account_billing_window_states ADD COLUMN IF NOT EXISTS history_repair_version INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	for _, query := range []string{
		`CREATE INDEX IF NOT EXISTS idx_billing_history_pending ON usage_account_billing_window_states(account_id,window_kind) WHERE history_repair_version=0`,
		`CREATE TABLE IF NOT EXISTS usage_billing_history_repairs (
			account_id BIGINT NOT NULL, window_kind VARCHAR(16) NOT NULL,
			anchor_start BIGINT NOT NULL, window_seconds BIGINT NOT NULL,
			repair_version INTEGER NOT NULL, repaired_at BIGINT NOT NULL,
			status VARCHAR(32) NOT NULL, reason VARCHAR(64) NOT NULL,
			original_amount DOUBLE PRECISION NOT NULL, restored_amount DOUBLE PRECISION NOT NULL,
			source_rows BIGINT NOT NULL, boundary_amount DOUBLE PRECISION NOT NULL,
			PRIMARY KEY(account_id,window_kind,anchor_start,window_seconds,repair_version)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_billing_history_report ON usage_billing_history_repairs(repaired_at,account_id,window_kind)`,
		`CREATE INDEX IF NOT EXISTS idx_billing_history_status ON usage_billing_history_repairs(status,repaired_at)`,
	} {
		if _, err := db.conn.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	return nil
}

// StartBillingHistoryRepair runs one bounded worker, outside inference and
// admin reads. Row locks coordinate replicas and clears. A process exit leaves
// uncommitted work pending; completed generations are never replayed.
func (db *DB) StartBillingHistoryRepair() {
	db.billingHistoryRepairOnce.Do(func() {
		db.RunBackgroundTask(func(ctx context.Context) {
			delay := time.Second
			for {
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				processed, changed, review, err := db.repairBillingHistoryBatch(ctx)
				if err != nil && ctx.Err() == nil {
					// Never log SQL/connection strings or account credentials.
					log.Printf("[billing-history] batch interrupted; retry in 30s (processed=%d)", processed)
				}
				if changed > 0 || review > 0 {
					log.Printf("[billing-history] repaired=%d needs_review=%d; details: /api/admin/accounts/billing-history-repairs", changed, review)
				}
				delay = 30 * time.Second
				if err == nil && processed == 8 {
					delay = 250 * time.Millisecond
				}
			}
		})
	})
}

func (db *DB) repairBillingHistoryBatch(ctx context.Context) (processed, changed, review int, resultErr error) {
	queryCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	rows, err := db.conn.QueryContext(queryCtx, billingHistoryPendingQuery)
	if err != nil {
		cancel()
		return 0, 0, 0, err
	}
	keys := make([]AccountBillingWindowKey, 0, 8)
	for rows.Next() {
		var key AccountBillingWindowKey
		if err = rows.Scan(&key.AccountID, &key.Kind); err != nil {
			break
		}
		keys = append(keys, key)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	cancel()
	if err != nil {
		return 0, 0, 0, err
	}
	for _, key := range keys {
		itemCtx, itemCancel := context.WithTimeout(ctx, 2*time.Second)
		status, err := db.repairBillingHistoryWindow(itemCtx, key)
		itemCancel()
		if err != nil {
			resultErr = err
			continue
		}
		if status == "" {
			continue // Another replica owns or completed this row.
		}
		processed++
		switch status {
		case "repaired":
			changed++
		case "needs_review":
			review++
		}
	}
	return
}

func (db *DB) repairBillingHistoryWindow(ctx context.Context, key AccountBillingWindowKey) (status string, err error) {
	err = db.withWriteTx(ctx, func(tx *sql.Tx) error {
		query := `SELECT anchor_start,window_seconds,account_billed FROM usage_account_billing_window_states WHERE account_id=$1 AND window_kind=$2 AND history_repair_version=0`
		if !db.isSQLite() {
			query += ` FOR UPDATE SKIP LOCKED`
		}
		var anchor, seconds int64
		var original float64
		if err := tx.QueryRowContext(ctx, query, key.AccountID, key.Kind).Scan(&anchor, &seconds, &original); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		status = "unchanged"
		reason := "exact_hourly_archive"
		restored, boundary := original, 0.0
		var sourceRows int64
		valid := !math.IsNaN(original) && !math.IsInf(original, 0) && original >= 0 && seconds > 0 && seconds <= 32*86400 && anchor > 0
		if !valid {
			status, reason = "needs_review", "invalid_window_or_amount"
		} else {
			start := time.Unix(0, anchor).UTC()
			end := start.Add(time.Duration(seconds) * time.Second)
			floorStart, floorEnd := start.Truncate(time.Hour), end.Truncate(time.Hour)
			ceilStart, ceilEnd := floorStart, floorEnd
			if !start.Equal(floorStart) {
				ceilStart = floorStart.Add(time.Hour)
			}
			if !end.Equal(floorEnd) {
				ceilEnd = floorEnd.Add(time.Hour)
			}
			var legacy int
			// Untyped archives are added separately by the reader. Their overlap
			// cannot be inferred from hourly aggregates; do not count them twice.
			err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM usage_account_billing_window_rollups WHERE account_id=$1 AND window_start BETWEEN $2 AND $3 AND account_billed<>0`, key.AccountID, accountBillingWindowRollupKey(start.Add(-maxLegacyAccountBillingWindowDrift)), accountBillingWindowRollupKey(start.Add(maxLegacyAccountBillingWindowDrift))).Scan(&legacy)
			if err != nil {
				return err
			}
			var sum, minimum float64
			err = tx.QueryRowContext(ctx, billingHistorySourceQuery, key.AccountID, floorStart.Unix(), ceilEnd.Unix(), ceilStart.Unix(), floorEnd.Unix()).Scan(&sourceRows, &sum, &boundary, &minimum)
			if err != nil {
				return err
			}
			switch {
			case legacy > 0:
				status, reason = "needs_review", "legacy_archive_overlap"
			case math.IsNaN(sum) || math.IsInf(sum, 0) || math.IsNaN(boundary) || math.IsInf(boundary, 0) || minimum < 0:
				status, reason = "needs_review", "invalid_source_amount"
			case boundary != 0:
				status, reason = "needs_review", "boundary_precision_lost"
			case sourceRows == 0 && original != 0:
				status, reason = "needs_review", "archive_source_missing"
			default:
				restored = sum
				if math.Abs(sum-original) > 1e-9*math.Max(1, math.Abs(original)) {
					status = "repaired"
				} else {
					restored = original
				}
			}
		}
		// Audit and correction commit together. No credentials, bodies, current
		// model prices, user balances or cumulative baseline are touched.
		_, err := tx.ExecContext(ctx, `INSERT INTO usage_billing_history_repairs(account_id,window_kind,anchor_start,window_seconds,repair_version,repaired_at,status,reason,original_amount,restored_amount,source_rows,boundary_amount)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT(account_id,window_kind,anchor_start,window_seconds,repair_version) DO NOTHING`, key.AccountID, key.Kind, anchor, seconds, billingHistoryRepairVersion, time.Now().UnixMilli(), status, reason, original, restored, sourceRows, boundary)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE usage_account_billing_window_states SET account_billed=$1,history_repair_version=$2 WHERE account_id=$3 AND window_kind=$4 AND anchor_start=$5 AND window_seconds=$6`, restored, billingHistoryRepairVersion, key.AccountID, key.Kind, anchor, seconds)
		if err != nil {
			return err
		}
		return nil
	})
	return status, err
}
