package database

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDisplayWindowBillingMatchesExactIncludingMissingRanges(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, _ := meteringTestDB(t, driver)
			ctx := t.Context()
			now := time.Now().UTC().Truncate(time.Second)
			key, err := db.InsertAPIKey(ctx, "fixture", "local-display-cost")
			require.NoError(t, err)
			var windows []AccountBillingWindow
			var ids []int64
			for i := range 25 {
				id, err := db.InsertAccount(ctx, fmt.Sprint("account", i), fmt.Sprint("fixture-", i), "")
				require.NoError(t, err)
				ids = append(ids, id)
				if i%4 != 0 {
					windows = append(windows, AccountBillingWindow{AccountID: id, Kind: AccountBillingWindow5h, Start: now.Add(-time.Hour), Duration: 5 * time.Hour})
				}
				if i%4 != 1 {
					windows = append(windows, AccountBillingWindow{AccountID: id, Kind: AccountBillingWindowLong, Start: now.Add(-2 * 24 * time.Hour), Duration: 7 * 24 * time.Hour})
				}
			}
			check := func() {
				t.Helper()
				expected, err := db.GetAccountsBilledWindowSnapshots(ctx, windows)
				require.NoError(t, err)
				got, err := db.GetDisplayBilledWindowSnapshots(ctx, windows)
				require.NoError(t, err)
				require.Len(t, got, len(expected))
				if driver == "postgres" {
					checkPageUsageReference(t, db, ids, now, windows)
				}
				for k, w := range expected {
					a, ok := got[k]
					require.True(t, ok)
					require.Equal(t, w.Start, a.Start)
					require.Equal(t, w.End, a.End)
					requireMeteringClose(t, a.Amount, w.Amount)
				}
			}
			check()
			version, err := db.AccountDisplayWindowVersion(ctx, ids)
			require.NoError(t, err)
			for _, mode := range []string{UsageLogModeFull, UsageLogModeOff} {
				db.SetUsageLogConfig(mode, 512, 300)
				for i, id := range ids[:len(ids)-1] {
					for j, status := range []int{200, 200, 429, 499, 200, 200} {
						in := meteringInput(key, id)
						in.StatusCode = status
						in.RequestID = fmt.Sprintf("admin-%s-%d-%d", mode, i, j)
						if j == 1 {
							in.IsRetryAttempt = true
						}
						if j == 4 {
							in.InternalReason = "internal"
						}
						if j == 5 {
							in.InternalReason = "  "
						}
						require.NoError(t, db.InsertUsageLog(ctx, &in))
					}
				}
				db.FlushUsageLogs()
			}
			check()
			same, err := db.AccountDisplayWindowVersion(ctx, ids)
			require.NoError(t, err)
			require.Equal(t, version, same)
			for _, source := range []string{"usage_logs", "usage_metering"} {
				_, err := db.conn.ExecContext(ctx, "UPDATE "+source+" SET created_at=$1 WHERE status_code=429", db.timeArg(now.Add(-23*time.Hour)))
				require.NoError(t, err)
				_, err = db.conn.ExecContext(ctx, "UPDATE "+source+" SET created_at=$1 WHERE account_id=$2", db.timeArg(now.Add(4*time.Hour)), ids[2])
				require.NoError(t, err)
				_, err = db.conn.ExecContext(ctx, "UPDATE "+source+" SET created_at=$1 WHERE account_id=$2", db.timeArg(now.Add(-time.Hour)), ids[3])
				require.NoError(t, err)
			}
			check()
			require.NoError(t, db.ClearUsageLogs(ctx, windows...))
			after, err := db.AccountDisplayWindowVersion(ctx, ids)
			require.NoError(t, err)
			if driver == "postgres" {
				require.NotEmpty(t, version)
				require.NotEqual(t, version, after)
			}
			check()
			windows[0].Start = windows[0].Start.Add(windows[0].Duration)
			check()
		})
	}
}

func checkPageUsageReference(t *testing.T, db *DB, ids []int64, now time.Time, windows []AccountBillingWindow) {
	t.Helper()
	ctx := t.Context()
	expected, err := db.GetAccountPageTimeRanges(ctx, ids, now)
	require.NoError(t, err)
	wantModels, err := db.GetAccountModelCountsSinceByIDs(ctx, ids, StartOfDay(now))
	require.NoError(t, err)
	wantBills, err := db.GetAccountsBilledWindowSnapshots(ctx, windows)
	require.NoError(t, err)
	page, err := db.GetAccountPageDisplayUsage(ctx, ids, now, windows)
	require.NoError(t, err)
	require.Equal(t, wantModels, page.Models)
	for _, hours := range []int{1, 24} {
		recent, since := now.Add(-time.Hour), now.Add(-time.Duration(hours)*time.Hour)
		hourly, whole, err := db.GetAccountAllowanceBurn(ctx, ids, recent, since)
		require.NoError(t, err)
		for i, metric := range []map[int64]*AccountTimeRangeUsage{hourly, whole} {
			original, err := db.GetAccountUsageSinceByIDs(ctx, ids, []time.Time{recent, since}[i])
			require.NoError(t, err)
			for _, id := range ids {
				var spent, want float64
				if item := metric[id]; item != nil {
					spent = item.AccountBilled
				}
				if item := original[id]; item != nil {
					want = item.AccountBilled
				}
				requireMeteringClose(t, spent, want)
			}
		}
	}
	counts, err := db.accountRequestCountsSince(ctx, ids, now.AddDate(0, 0, -7))
	require.NoError(t, err)
	for _, id := range ids {
		// A 499-only, internal-only or pre-seven-day row may be absent on
		// either path. The admin response always emits zero counts in that case.
		a, b := counts[id], page.Counts[id]
		if a == nil {
			a = &AccountRequestCount{AccountID: id}
		}
		if b == nil {
			b = &AccountRequestCount{AccountID: id}
		}
		require.Equal(t, a, b, "id %d", id)
	}
	require.Len(t, page.Billed, len(wantBills))
	for k, v := range wantBills {
		got, ok := page.Billed[k]
		require.True(t, ok)
		require.Equal(t, v.Start, got.Start)
		require.Equal(t, v.End, got.End)
		requireMeteringClose(t, v.Amount, got.Amount)
	}
	equal := func(a, b map[int64]*AccountTimeRangeUsage) {
		t.Helper()
		require.Len(t, b, len(a))
		for id, x := range a {
			y := b[id]
			require.NotNil(t, y)
			require.Equal(t, x.AccountID, y.AccountID)
			require.Equal(t, x.Tokens, y.Tokens)
			require.Equal(t, x.Requests, y.Requests)
			requireMeteringClose(t, x.AccountBilled, y.AccountBilled)
			requireMeteringClose(t, x.UserBilled, y.UserBilled)
		}
	}
	equal(expected.Short, page.Ranges.Short)
	equal(expected.Long, page.Ranges.Long)
	equal(expected.Today, page.Ranges.Today)
}

func TestDisplayPageMixedGenerationsAndBoundaries(t *testing.T) {
	db, _ := meteringTestDB(t, "postgres")
	ctx := t.Context()
	now := time.Date(2026, 11, 25, 12, 20, 0, 0, time.FixedZone("local", 8*3600))
	short, long, today := now.Add(-5*time.Hour), now.AddDate(0, 0, -7), StartOfDay(now)
	var ids []int64
	var windows []AccountBillingWindow
	for i := range 9 {
		id, err := db.InsertAccount(ctx, fmt.Sprintf("display-%d", i), "fixture", "")
		require.NoError(t, err)
		ids = append(ids, id)
		if i%3 == 0 {
			windows = append(windows, AccountBillingWindow{AccountID: id, Kind: AccountBillingWindowLong, Start: now.AddDate(0, 0, -14), Duration: 15 * 24 * time.Hour})
		}
		if i%2 == 0 {
			windows = append(windows, AccountBillingWindow{AccountID: id, Kind: AccountBillingWindow5h, Start: short, Duration: 5 * time.Hour})
		}
	}
	_, err := db.conn.ExecContext(ctx, "UPDATE accounts SET credential_generation=2")
	require.NoError(t, err)
	ids = append(ids, 99999, ids[1])
	for i, id := range ids {
		if i == len(ids)-1 {
			continue
		}
		for j, at := range []time.Time{today, today.Add(-time.Second), short, now, now.Add(-time.Microsecond), short.Add(-time.Microsecond), long, long.Add(-time.Microsecond), now.Add(-10 * 24 * time.Hour), now.Add(-time.Minute), now.Add(-time.Minute * 5)} {
			status := []int{200, 503, 200, 499, 403, 429, 200, 200, 200, 200, 503}[j]
			reason := []string{"", "  ", "internal", ""}[(i+j)%4]
			_, err = db.conn.ExecContext(ctx, `INSERT INTO usage_logs(account_id,created_at,status_code,is_retry_attempt,internal_reason,credential_generation,
     total_tokens,account_billed,user_billed,model,effective_model,first_token_ms)
     VALUES($1,$2,$3,$4,$5,$6,11,0.125,0.375,'default',$7,$8)`,
				id, at, status, i%5 == 1, reason, (i+j)%3, []string{"", "first", "second"}[i%3], j*180)
			require.NoError(t, err)
		}
	}
	checkPageUsageReference(t, db, ids, now, nil)
	checkPageUsageReference(t, db, ids, now, windows)
	require.NoError(t, db.ClearUsageLogs(ctx, windows...))
	checkPageUsageReference(t, db, ids, now, windows)
	_, err = db.GetAccountPageDisplayUsage(ctx, ids[:4], now, windows)
	require.Error(t, err)
}
