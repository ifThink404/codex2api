package database

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAccountBilledWindowBoundsSurviveClearAndRestart(t *testing.T) {
	for _, mode := range []string{UsageLogModeFull, UsageLogModeOff} {
		for _, duration := range []time.Duration{5 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour} {
			t.Run(fmt.Sprintf("%s/%s", mode, duration), func(t *testing.T) {
				db, reopen := meteringTestDB(t, "sqlite")
				db.SetUsageLogConfig(mode, 1000, 300)
				start := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
				kind := AccountBillingWindowLong
				if duration == 5*time.Hour {
					kind = AccountBillingWindow5h
				}
				window := AccountBillingWindow{AccountID: 42, Kind: kind, Start: start, Duration: duration}
				table := "usage_logs"
				if mode == UsageLogModeOff {
					table = "usage_metering"
				}
				for _, row := range []struct {
					at     time.Time
					amount float64
				}{
					{start.Add(-time.Second), 9000}, {start, 1199}, {start.Add(duration - time.Second), 1},
					{start.Add(duration), 1200}, {start.Add(duration + time.Hour), 5000},
				} {
					require.NoError(t, db.InsertUsageLog(t.Context(), &UsageLogInput{AccountID: 42, Model: "gpt-5.4", StatusCode: 200, InputTokens: 1000}))
					db.FlushUsageLogs()
					_, err := db.conn.ExecContext(t.Context(), "UPDATE "+table+" SET created_at=$1, account_billed=$2 WHERE id=(SELECT MAX(id) FROM "+table+")", db.timeArg(row.at), row.amount)
					require.NoError(t, err)
				}
				for repeat := 0; repeat < 3; repeat++ {
					got, err := db.GetAccountBilledWindow(t.Context(), window)
					require.NoError(t, err)
					require.Equal(t, 1200.0, got, "only [start,end) belongs to this period")
					require.NoError(t, db.ClearUsageLogs(t.Context(), window))
					require.NoError(t, db.Close())
					db = reopen()
				}
				current := window
				current.Start = window.Start.Add(window.Duration)
				got, err := db.GetAccountBilledWindow(t.Context(), current)
				require.NoError(t, err)
				require.Equal(t, 6200.0, got, "clearing with a stale boundary must not lose the next period")
				totals, err := db.GetUsageStatsSummary(t.Context(), time.Time{}, time.Time{}, "")
				require.NoError(t, err)
				require.Equal(t, 16400.0, totals.TotalAccountBilled, "moving facts must not duplicate cumulative billing")
			})
		}
	}
}

func TestBillingWindowTailMoveRollsBackWithClear(t *testing.T) {
	db, _ := meteringTestDB(t, "sqlite")
	start := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	window := AccountBillingWindow{AccountID: 42, Kind: AccountBillingWindowLong, Start: start, Duration: 7 * 24 * time.Hour}
	_, err := db.conn.ExecContext(t.Context(), `INSERT INTO usage_logs(account_id,status_code,account_billed,created_at) VALUES (42,200,100,$1),(42,200,200,$2)`, db.timeArg(start), db.timeArg(start.Add(window.Duration)))
	require.NoError(t, err)
	_, err = db.conn.ExecContext(t.Context(), `CREATE TRIGGER abort_clear BEFORE DELETE ON usage_logs BEGIN SELECT RAISE(ABORT,'clear failure fixture'); END`)
	require.NoError(t, err)
	require.Error(t, db.ClearUsageLogs(t.Context(), window))
	var details, metering int
	require.NoError(t, db.conn.QueryRow(`SELECT COUNT(*) FROM usage_logs`).Scan(&details))
	require.NoError(t, db.conn.QueryRow(`SELECT COUNT(*) FROM usage_metering`).Scan(&metering))
	require.Equal(t, 2, details)
	require.Zero(t, metering)
}

func TestAccountBilledWindowSnapshotUsesCanonicalPeriod(t *testing.T) {
	db, _ := meteringTestDB(t, "sqlite")
	old := AccountBillingWindow{AccountID: 42, Kind: AccountBillingWindowLong, Start: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), Duration: 7 * 24 * time.Hour}
	current := old
	current.Start = current.Start.Add(time.Hour)
	_, err := db.GetAccountBilledWindow(t.Context(), current)
	require.NoError(t, err)
	snapshots, err := db.GetAccountsBilledWindowSnapshots(t.Context(), []AccountBillingWindow{old})
	require.NoError(t, err)
	snapshot := snapshots[AccountBillingWindowKey{AccountID: 42, Kind: AccountBillingWindowLong}]
	require.True(t, current.Start.Equal(snapshot.Start))
	require.True(t, current.Start.Add(current.Duration).Equal(snapshot.End), "amount must retain its real period even for a stale caller")
}
