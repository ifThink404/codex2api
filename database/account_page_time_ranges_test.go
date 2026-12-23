package database

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAccountPageTimeRangesMatchIndividualQueries(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, _ := meteringTestDB(t, driver)
			ctx := t.Context()
			now := time.Date(2026, 11, 25, 12, 20, 0, 0, time.FixedZone("UTC+8", 8*3600))
			a, err := db.InsertAccount(ctx, "fixture", "fixture", "")
			require.NoError(t, err)
			_, err = db.conn.ExecContext(ctx, "UPDATE accounts SET credential_generation=2 WHERE id=$1", a)
			require.NoError(t, err)
			onlyArchive := a + 200
			short, long, day := now.Add(-5*time.Hour), now.AddDate(0, 0, -7), StartOfDay(now)
			for _, row := range []struct {
				at         time.Time
				code       int
				retry      bool
				reason     string
				generation int
			}{
				{day, 200, false, "", 0}, {day.Add(-time.Second), 400, false, "", 0}, {short, 200, false, " ", 2},
				{short.Add(-time.Second), 200, false, "", 0}, {long, 302, false, "", 0}, {long.Add(-time.Second), 200, false, "", 0},
				{now, 200, false, "probe", 2}, {now, 200, false, "probe", 1}, {now, 200, false, "", 1},
				{now, 499, false, "", 0}, {now, 429, true, "", 0}, {now, 500, false, "", 0},
			} {
				_, err := db.conn.ExecContext(ctx, `INSERT INTO usage_logs(account_id,created_at,status_code,is_retry_attempt,internal_reason,credential_generation,total_tokens,account_billed,user_billed) VALUES($1,$2,$3,$4,$5,$6,11,0.125,0.375)`, a, db.timeArg(row.at), row.code, row.retry, row.reason, row.generation)
				require.NoError(t, err)
			}
			for _, id := range []int64{a, onlyArchive} {
				_, err := db.conn.ExecContext(ctx, `INSERT INTO usage_account_hourly_rollups(bucket_start,account_id,end_user_requests,end_user_tokens,end_user_account_billed,end_user_user_billed) VALUES($1,$2,3,10,1.25,2.75)`, long.Unix()/3600*3600, id)
				require.NoError(t, err)
			}
			ids := []int64{a, onlyArchive, a, a + 1000}
			got, err := db.GetAccountPageTimeRanges(ctx, ids, now)
			require.NoError(t, err)
			wantShort, wantLong, err := db.GetAccountUsageWindowsByIDs(ctx, ids, short, long)
			require.NoError(t, err)
			wantToday, err := db.GetAccountUsageSinceByIDs(ctx, ids, day)
			require.NoError(t, err)
			require.Equal(t, wantShort, got.Short)
			require.Equal(t, wantLong, got.Long)
			require.Equal(t, wantToday, got.Today)
		})
	}
}

func TestAccountPageCombinesDetailedMeteredAndArchivedRows(t *testing.T) {
	for _, driver := range []string{"postgres", "sqlite"} {
		t.Run(driver, func(t *testing.T) {
			db, _ := meteringTestDB(t, driver)
			ctx := t.Context()
			id, err := db.InsertAccount(ctx, "page-source", "fixture", "")
			require.NoError(t, err)
			other, err := db.InsertAccount(ctx, "other-page-source", "fixture", "")
			require.NoError(t, err)
			now := time.Now()
			var batch []usageLogEntry
			for _, row := range []struct {
				detail   bool
				status   int
				retry    bool
				internal string
				tokens   int
			}{
				{true, 200, false, "", 4},
				{false, 200, false, "", 8},
				{true, 429, false, "", 2},
				{false, 429, true, "", 32},
				{true, 499, false, "", 64},
				{false, 200, false, "probe", 16},
			} {
				batch = append(batch, usageLogEntry{
					AccountID: id, Model: "same", StatusCode: row.status, IsRetryAttempt: row.retry, InternalReason: row.internal,
					TotalTokens: row.tokens, AccountBilled: float64(row.tokens) / 16, UserBilled: float64(row.tokens) / 8,
					StoreUsageLog: row.detail, StoreMetering: !row.detail,
				})
			}
			require.NoError(t, db.insertUsageLogBatch(ctx, batch))
			for _, table := range []string{"usage_logs", "usage_metering"} {
				_, err = db.conn.ExecContext(ctx, "UPDATE "+table+" SET created_at=$1 WHERE account_id=$2", db.timeArg(now), id)
				require.NoError(t, err)
			}
			_, err = db.conn.ExecContext(ctx, `INSERT INTO usage_account_hourly_rollups
				(bucket_start,account_id,status_code,model,end_user_requests,success_requests,end_user_tokens,end_user_account_billed,end_user_user_billed)
				VALUES($1,$2,200,'same',3,3,12,0.75,1.5)`, now.Unix()/3600*3600, id)
			require.NoError(t, err)
			for _, ids := range [][]int64{{id}, {id, other, id}} {
				ranges, err := db.GetAccountPageTimeRanges(ctx, ids, now)
				require.NoError(t, err)
				require.Equal(t, &AccountTimeRangeUsage{AccountID: id, Requests: 7, Tokens: 42, AccountBilled: 2.625, UserBilled: 5.25}, ranges.Today[id])
				rolling := &AccountTimeRangeUsage{AccountID: id, Requests: 6, Tokens: 26, AccountBilled: 1.625, UserBilled: 3.25}
				require.Equal(t, rolling, ranges.Short[id])
				require.Equal(t, rolling, ranges.Long[id])
				counts, err := db.GetAccountRequestCountsByIDs(ctx, ids)
				require.NoError(t, err)
				require.EqualValues(t, 5, counts[id].SuccessCount)
				require.EqualValues(t, 5, counts[id].SuccessModelCounts["same"])
				require.EqualValues(t, 1, counts[id].ErrorStatusCounts[429])
				require.EqualValues(t, 1, counts[id].RetryErrorCount)
				require.EqualValues(t, 2, counts[id].RateLimitAttemptCount)
				require.NotContains(t, counts, other)
			}
		})
	}
}

func TestAccountPageStatsVersionTracksPostedLedgerAndWindow(t *testing.T) {
	db, _ := meteringTestDB(t, "postgres")
	ctx := t.Context()
	id, err := db.InsertAccount(ctx, "page-version", "fixture", "")
	require.NoError(t, err)
	ids := []int64{id}
	version := func(windows bool) string {
		t.Helper()
		v, e := db.AccountPageStatsVersion(ctx, ids, windows)
		require.NoError(t, e)
		require.NotEmpty(t, v)
		return v
	}
	first := version(false)
	db.SetUsageLogConfig(UsageLogModeErrors, 1000, 300)
	input := meteringInput(0, id)
	require.NoError(t, db.InsertUsageLog(ctx, &input))
	db.FlushUsageLogs()
	second := version(false)
	require.NotEqual(t, first, second)
	v := version(true)
	_, err = db.GetAccountBilledWindow(ctx, AccountBillingWindow{AccountID: id, Kind: AccountBillingWindow5h, Start: time.Now().Add(-time.Hour), Duration: 5 * time.Hour})
	require.NoError(t, err)
	require.NotEqual(t, v, version(true))
	require.Equal(t, second, version(false))
	v = version(true)
	_, err = db.conn.ExecContext(ctx, "UPDATE accounts SET credential_generation=credential_generation+1 WHERE id=$1", id)
	require.NoError(t, err)
	require.NotEqual(t, v, version(true))
	require.NoError(t, db.ClearUsageLogs(ctx))
	require.NotEqual(t, second, version(false))
}
