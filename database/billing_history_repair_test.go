package database

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func historyRepairWindow() AccountBillingWindow {
	return AccountBillingWindow{AccountID: 42, Kind: AccountBillingWindowLong, Start: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), Duration: 7 * 24 * time.Hour}
}

func seedHistoryState(t *testing.T, db *DB, window AccountBillingWindow, amount float64) {
	t.Helper()
	_, err := db.conn.ExecContext(t.Context(), `INSERT INTO usage_account_billing_window_states(account_id,window_kind,anchor_start,window_seconds,account_billed) VALUES($1,$2,$3,$4,$5)`, window.AccountID, window.Kind, window.Start.UnixNano(), int64(window.Duration/time.Second), amount)
	require.NoError(t, err)
}

func seedHistoryHour(t *testing.T, db *DB, window AccountBillingWindow, at time.Time, status int, amount float64) {
	t.Helper()
	_, err := db.conn.ExecContext(t.Context(), `INSERT INTO usage_account_hourly_rollups(bucket_start,account_id,status_code,account_billed) VALUES($1,$2,$3,$4)`, at.Truncate(time.Hour).Unix(), window.AccountID, status, amount)
	require.NoError(t, err)
}

func TestBillingHistoryRepairRestoresOldUnboundedArchiveAndNextPeriod(t *testing.T) {
	db, reopen := meteringTestDB(t, "sqlite")
	w := historyRepairWindow()
	for i, amount := range []float64{1200, 1200, 1300} {
		_, err := db.conn.ExecContext(t.Context(), `INSERT INTO usage_logs(account_id,status_code,account_billed,user_billed,created_at) VALUES($1,200,$2,$3,$4)`, w.AccountID, amount, amount*2, db.timeArg(w.Start.Add(time.Duration(i)*w.Duration+time.Hour)))
		require.NoError(t, err)
	}
	// Reproduce an old clear: hourly facts are sound but its typed window
	// accidentally contains all three periods. No raw details remain.
	require.NoError(t, db.ClearUsageLogs(t.Context()))
	seedHistoryState(t, db, w, 3700)
	before, err := db.GetUsageStatsSummary(t.Context(), time.Time{}, time.Time{}, "")
	require.NoError(t, err)
	require.Equal(t, 3700.0, before.TotalAccountBilled)
	key := AccountBillingWindowKey{AccountID: w.AccountID, Kind: w.Kind}
	status, err := db.repairBillingHistoryWindow(t.Context(), key)
	require.NoError(t, err)
	require.Equal(t, "repaired", status)
	got, err := db.GetAccountBilledWindow(t.Context(), w)
	require.NoError(t, err)
	require.Equal(t, 1200.0, got)
	report, err := db.GetBillingHistoryRepairReport(t.Context(), 42, "", 100, 0)
	require.NoError(t, err)
	require.Len(t, report.Records, 1)
	require.Equal(t, 3700.0, *report.Records[0].OriginalAmount)
	require.Equal(t, 1200.0, *report.Records[0].RestoredAmount)
	for i := 0; i < 3; i++ {
		require.NoError(t, db.Close())
		db = reopen()
		processed, _, _, err := db.repairBillingHistoryBatch(t.Context())
		require.NoError(t, err)
		require.Zero(t, processed, "restart must not apply correction a second time")
	}
	for i, expected := range []float64{1200, 1300} {
		next := w
		next.Start = next.Start.Add(time.Duration(i+1) * next.Duration)
		_, err = db.GetAccountBilledWindow(t.Context(), next)
		require.NoError(t, err)
		_, changed, review, err := db.repairBillingHistoryBatch(t.Context())
		require.NoError(t, err)
		require.Equal(t, 1, changed, "restore later history even though old code archived it into the first period")
		require.Zero(t, review)
		got, err = db.GetAccountBilledWindow(t.Context(), next)
		require.NoError(t, err)
		require.Equal(t, expected, got)
	}
	after, err := db.GetUsageStatsSummary(t.Context(), time.Time{}, time.Time{}, "")
	require.NoError(t, err)
	require.Equal(t, before.TotalAccountBilled, after.TotalAccountBilled)
	require.Equal(t, before.TotalUserBilled, after.TotalUserBilled, "repair is not a new charge or refund")
}

func TestBillingHistoryRepairKeepsLiveMeteringSeparate(t *testing.T) {
	for _, mode := range []string{UsageLogModeFull, UsageLogModeOff} {
		t.Run(mode, func(t *testing.T) {
			db, _ := meteringTestDB(t, "sqlite")
			db.SetUsageLogConfig(mode, 1000, 300)
			w := historyRepairWindow()
			seedHistoryState(t, db, w, 5000)
			seedHistoryHour(t, db, w, w.Start.Add(time.Hour), 200, 1200)
			seedHistoryHour(t, db, w, w.Start.Add(time.Hour), 499, 9000)
			require.NoError(t, db.InsertUsageLog(t.Context(), &UsageLogInput{AccountID: 42, Model: "gpt-5.4", StatusCode: 200, InputTokens: 1000}))
			db.FlushUsageLogs()
			table := "usage_logs"
			if mode == UsageLogModeOff {
				table = "usage_metering"
			}
			_, err := db.conn.ExecContext(t.Context(), "UPDATE "+table+" SET created_at=$1,account_billed=100", db.timeArg(w.Start.Add(2*time.Hour)))
			require.NoError(t, err)
			_, _, _, err = db.repairBillingHistoryBatch(t.Context())
			require.NoError(t, err)
			for i := 0; i < 3; i++ {
				got, err := db.GetAccountBilledWindow(t.Context(), w)
				require.NoError(t, err)
				require.Equal(t, 1300.0, got, "live cost counted exactly once, 499 excluded")
				require.NoError(t, db.ClearUsageLogs(t.Context(), w))
				_, _, _, err = db.repairBillingHistoryBatch(t.Context())
				require.NoError(t, err)
			}
		})
	}
}

func TestBillingHistoryRepairPreservesAmbiguousHistory(t *testing.T) {
	for _, scenario := range []string{"boundary_precision_lost", "archive_source_missing", "legacy_archive_overlap", "invalid_window_or_amount", "invalid_source_amount"} {
		t.Run(scenario, func(t *testing.T) {
			db, _ := meteringTestDB(t, "sqlite")
			w := historyRepairWindow()
			if scenario == "boundary_precision_lost" {
				w.Start = w.Start.Add(30 * time.Minute)
			}
			if scenario == "invalid_window_or_amount" {
				w.Duration = 90 * 24 * time.Hour
			}
			seedHistoryState(t, db, w, 5000)
			if scenario != "archive_source_missing" {
				amount := 1200.0
				if scenario == "invalid_source_amount" {
					amount = -1200
				}
				seedHistoryHour(t, db, w, w.Start, 200, amount)
			}
			if scenario == "legacy_archive_overlap" {
				_, err := db.conn.ExecContext(t.Context(), `INSERT INTO usage_account_billing_window_rollups(account_id,window_start,account_billed) VALUES(42,$1,100)`, w.Start.Unix())
				require.NoError(t, err)
			}
			_, changed, review, err := db.repairBillingHistoryBatch(t.Context())
			require.NoError(t, err)
			require.Zero(t, changed)
			require.Equal(t, 1, review)
			report, err := db.GetBillingHistoryRepairReport(t.Context(), 42, "needs_review", 100, 0)
			require.NoError(t, err)
			require.Len(t, report.Records, 1)
			require.Equal(t, scenario, report.Records[0].Reason)
			require.Equal(t, 5000.0, *report.Records[0].OriginalAmount)
			require.Equal(t, 5000.0, *report.Records[0].RestoredAmount)
		})
	}
}

func TestBillingHistoryRepairExactPartialHourWhenBoundariesEmpty(t *testing.T) {
	db, _ := meteringTestDB(t, "sqlite")
	w := historyRepairWindow()
	w.Start = w.Start.Add(30 * time.Minute)
	seedHistoryState(t, db, w, 5000)
	seedHistoryHour(t, db, w, w.Start.Add(time.Hour), 200, 1200)
	seedHistoryHour(t, db, w, w.Start.Add(w.Duration), 200, 0)
	_, changed, review, err := db.repairBillingHistoryBatch(t.Context())
	require.NoError(t, err)
	require.Equal(t, 1, changed)
	require.Zero(t, review)
	got, err := db.GetAccountBilledWindow(t.Context(), w)
	require.NoError(t, err)
	require.Equal(t, 1200.0, got)
}

func TestBillingHistoryRepairAuditAndCorrectionAreAtomic(t *testing.T) {
	db, _ := meteringTestDB(t, "sqlite")
	w := historyRepairWindow()
	seedHistoryState(t, db, w, 5000)
	seedHistoryHour(t, db, w, w.Start.Add(time.Hour), 200, 1200)
	_, err := db.conn.ExecContext(t.Context(), `CREATE TRIGGER abort_history_repair BEFORE UPDATE ON usage_account_billing_window_states BEGIN SELECT RAISE(ABORT,'repair fixture'); END`)
	require.NoError(t, err)
	_, _, _, err = db.repairBillingHistoryBatch(t.Context())
	require.Error(t, err)
	report, err := db.GetBillingHistoryRepairReport(t.Context(), 42, "", 100, 0)
	require.NoError(t, err)
	require.Empty(t, report.Records)
	require.Equal(t, int64(1), report.Pending)
	_, err = db.conn.ExecContext(t.Context(), `DROP TRIGGER abort_history_repair`)
	require.NoError(t, err)
	_, changed, _, err := db.repairBillingHistoryBatch(t.Context())
	require.NoError(t, err)
	require.Equal(t, 1, changed)
}

func TestBillingHistoryRepairConcurrentWorkersAndClear(t *testing.T) {
	db, _ := meteringTestDB(t, "sqlite")
	w := historyRepairWindow()
	seedHistoryState(t, db, w, 5000)
	seedHistoryHour(t, db, w, w.Start.Add(time.Hour), 200, 1200)
	_, err := db.conn.ExecContext(t.Context(), `INSERT INTO usage_logs(account_id,status_code,account_billed,created_at) VALUES(42,200,100,$1)`, db.timeArg(w.Start.Add(2*time.Hour)))
	require.NoError(t, err)
	errors := make(chan error, 6)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(clear bool) {
			defer wg.Done()
			if clear {
				errors <- db.ClearUsageLogs(t.Context(), w)
			} else {
				_, err := db.repairBillingHistoryWindow(t.Context(), AccountBillingWindowKey{AccountID: 42, Kind: w.Kind})
				errors <- err
			}
		}(i == 0)
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		require.NoError(t, err)
	}
	got, err := db.GetAccountBilledWindow(t.Context(), w)
	require.NoError(t, err)
	require.Equal(t, 1300.0, got)
	report, err := db.GetBillingHistoryRepairReport(t.Context(), 42, "", 100, 0)
	require.NoError(t, err)
	require.Len(t, report.Records, 1)
}

func TestBillingHistoryRepairWorkerResumeAndShutdown(t *testing.T) {
	db, reopen := meteringTestDB(t, "sqlite")
	w := historyRepairWindow()
	seedHistoryState(t, db, w, 5000)
	seedHistoryHour(t, db, w, w.Start.Add(time.Hour), 200, 1200)
	require.NoError(t, db.Close())
	db = reopen()
	db.StartBillingHistoryRepair()
	db.StartBillingHistoryRepair()
	require.Eventually(t, func() bool {
		report, err := db.GetBillingHistoryRepairReport(context.Background(), 42, "repaired", 100, 0)
		return err == nil && len(report.Records) == 1 && report.Pending == 0
	}, 5*time.Second, 100*time.Millisecond)
	started := time.Now()
	require.NoError(t, db.Close())
	require.Less(t, time.Since(started), 4*time.Second, "shutdown cancels the idle worker")
}

func TestBillingHistoryRepairBatchLimitAndReportPagination(t *testing.T) {
	db, _ := meteringTestDB(t, "sqlite")
	for i := 1; i <= 11; i++ {
		w := historyRepairWindow()
		w.AccountID = int64(i)
		seedHistoryState(t, db, w, 5000)
		seedHistoryHour(t, db, w, w.Start.Add(time.Hour), 200, float64(i))
	}
	processed, changed, _, err := db.repairBillingHistoryBatch(t.Context())
	require.NoError(t, err)
	require.Equal(t, 8, processed)
	require.Equal(t, 8, changed)
	report, err := db.GetBillingHistoryRepairReport(t.Context(), 0, "repaired", 2, 0)
	require.NoError(t, err)
	require.Equal(t, int64(3), report.Pending)
	require.Len(t, report.Records, 2)
	require.True(t, report.HasMore)
	for _, limit := range []int{0, 501} {
		_, err := db.GetBillingHistoryRepairReport(t.Context(), 0, "", limit, 0)
		require.Error(t, err, fmt.Sprintf("limit=%d", limit))
	}
}

func TestBillingHistoryRepairUsesBoundedIndexes(t *testing.T) {
	db, _ := meteringTestDB(t, "sqlite")
	w := historyRepairWindow()
	// 100,000 unrelated facts must not be scanned to repair eight accounts.
	_, err := db.conn.ExecContext(t.Context(), `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<100000)
		INSERT INTO usage_account_hourly_rollups(bucket_start,account_id,status_code,account_billed)
		SELECT $1,1000+n,200,1 FROM seq`, w.Start.Unix())
	require.NoError(t, err)
	for _, spec := range []struct {
		query string
		args  []any
		index string
	}{
		{billingHistoryPendingQuery, nil, "idx_billing_history_pending"},
		{billingHistorySourceQuery, []any{42, w.Start.Unix(), w.Start.Add(w.Duration).Unix(), w.Start.Unix(), w.Start.Add(w.Duration).Unix()}, "idx_usage_account_hourly_account_bucket"},
	} {
		rows, err := db.conn.QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+spec.query, spec.args...)
		require.NoError(t, err)
		var plan []string
		for rows.Next() {
			var id, parent, unused int
			var detail string
			require.NoError(t, rows.Scan(&id, &parent, &unused, &detail))
			plan = append(plan, detail)
		}
		require.NoError(t, rows.Err())
		require.NoError(t, rows.Close())
		require.Contains(t, strings.Join(plan, "\n"), spec.index)
	}
	for i := 1; i <= 8; i++ {
		w.AccountID = int64(i)
		seedHistoryState(t, db, w, 5000)
		for hour := 0; hour < 168; hour++ {
			seedHistoryHour(t, db, w, w.Start.Add(time.Duration(hour)*time.Hour), 200, 1)
		}
	}
	started := time.Now()
	processed, changed, review, err := db.repairBillingHistoryBatch(t.Context())
	require.NoError(t, err)
	require.Equal(t, 8, processed)
	require.Equal(t, 8, changed)
	require.Zero(t, review)
	t.Logf("repair batch: 8 accounts, 1,344 relevant + 100,000 unrelated hourly rows: %s", time.Since(started))
}

func TestBillingHistoryRepairPostgres(t *testing.T) {
	db, _ := meteringTestDB(t, "postgres")
	w := historyRepairWindow()
	seedHistoryState(t, db, w, 5000)
	seedHistoryHour(t, db, w, w.Start.Add(time.Hour), 200, 1200)
	_, err := db.conn.ExecContext(t.Context(), `INSERT INTO usage_logs(account_id,status_code,account_billed,created_at) VALUES(42,200,100,$1)`, db.timeArg(w.Start.Add(2*time.Hour)))
	require.NoError(t, err)
	// Hold the row as another replica would; SKIP LOCKED must return promptly.
	tx, err := db.conn.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), `SELECT 1 FROM usage_account_billing_window_states WHERE account_id=42 FOR UPDATE`)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	status, err := db.repairBillingHistoryWindow(ctx, AccountBillingWindowKey{AccountID: 42, Kind: w.Kind})
	cancel()
	require.NoError(t, tx.Rollback())
	require.NoError(t, err)
	require.Empty(t, status)
	_, changed, _, err := db.repairBillingHistoryBatch(t.Context())
	require.NoError(t, err)
	require.Equal(t, 1, changed)
	require.NoError(t, db.ClearUsageLogs(t.Context(), w))
	got, err := db.GetAccountBilledWindow(t.Context(), w)
	require.NoError(t, err)
	require.Equal(t, 1300.0, got)
}

func TestBillingHistoryRepairUpgradePreservesExistingState(t *testing.T) {
	db, reopen := meteringTestDB(t, "sqlite")
	w := historyRepairWindow()
	seedHistoryState(t, db, w, 5000)
	seedHistoryHour(t, db, w, w.Start.Add(time.Hour), 200, 1200)
	// Simulate a database created by the previously released schema.
	_, err := db.conn.ExecContext(t.Context(), `DROP INDEX idx_billing_history_pending`)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(t.Context(), `ALTER TABLE usage_account_billing_window_states DROP COLUMN history_repair_version`)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	db = reopen()
	var amount float64
	require.NoError(t, db.conn.QueryRow(`SELECT account_billed FROM usage_account_billing_window_states WHERE account_id=42`).Scan(&amount))
	require.Equal(t, 5000.0, amount, "schema migration must not silently change historical amounts")
	_, changed, _, err := db.repairBillingHistoryBatch(t.Context())
	require.NoError(t, err)
	require.Equal(t, 1, changed)
	report, err := db.GetBillingHistoryRepairReport(t.Context(), 42, "repaired", 100, 0)
	require.NoError(t, err)
	require.Equal(t, 5000.0, *report.Records[0].OriginalAmount)
	require.Equal(t, 1200.0, *report.Records[0].RestoredAmount)
}

func TestBillingHistoryRepairShortAndMonthlyPeriods(t *testing.T) {
	for _, duration := range []time.Duration{5 * time.Hour, 30 * 24 * time.Hour} {
		t.Run(duration.String(), func(t *testing.T) {
			db, _ := meteringTestDB(t, "sqlite")
			w := historyRepairWindow()
			w.Duration = duration
			if duration == 5*time.Hour {
				w.Kind = AccountBillingWindow5h
			}
			seedHistoryState(t, db, w, 5000)
			seedHistoryHour(t, db, w, w.Start.Add(time.Hour), 200, 1200)
			seedHistoryHour(t, db, w, w.Start.Add(w.Duration), 200, 3800)
			_, changed, _, err := db.repairBillingHistoryBatch(t.Context())
			require.NoError(t, err)
			require.Equal(t, 1, changed)
			got, err := db.GetAccountBilledWindow(t.Context(), w)
			require.NoError(t, err)
			require.Equal(t, 1200.0, got)
		})
	}
}
