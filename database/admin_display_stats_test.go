package database

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAdminDisplayStatsMatchDetailQueriesAndArchives(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, _ := meteringTestDB(t, driver)
			ctx := t.Context()
			id, err := db.InsertAccount(ctx, "window-source", "fixture-window", "")
			require.NoError(t, err)
			key, err := db.InsertAPIKey(ctx, "local", "local-usage-key")
			require.NoError(t, err)
			check := func() {
				t.Helper()
				now := time.Now()
				full, err := db.GetUsageStatsSummary(ctx, time.Time{}, time.Time{}, "")
				require.NoError(t, err)
				got, err := db.GetOpsUsageSummary(ctx, now)
				require.NoError(t, err)
				require.Equal(t, full.TodayRequests, got.TodayRequests)
				require.Equal(t, full.TodayTokens, got.TodayTokens)
				require.Equal(t, full.ErrorRate, got.ErrorRate)
				require.Equal(t, full.AvgDurationMs, got.AvgDurationMs)
				require.Equal(t, full.RPM, got.RPM)
				require.Equal(t, full.TPM, got.TPM)
				short, long := now.Add(-5*time.Hour), now.AddDate(0, 0, -7)
				a, b, err := db.GetAccountUsageWindows(ctx, long, short)
				require.NoError(t, err)
				ax, err := db.GetAccountTimeRangeUsage(ctx, short)
				require.NoError(t, err)
				bx, err := db.GetAccountTimeRangeUsage(ctx, long)
				require.NoError(t, err)
				require.Len(t, b, len(bx))
				require.Len(t, a, len(bx))
				for account, v := range bx {
					require.Equal(t, v.Requests, b[account].Requests)
					require.Equal(t, v.Tokens, b[account].Tokens)
					requireMeteringClose(t, v.AccountBilled, b[account].AccountBilled)
					requireMeteringClose(t, v.UserBilled, b[account].UserBilled)
					if w := ax[account]; w != nil {
						require.Equal(t, w.Requests, a[account].Requests)
						require.Equal(t, w.Tokens, a[account].Tokens)
						requireMeteringClose(t, w.AccountBilled, a[account].AccountBilled)
						requireMeteringClose(t, w.UserBilled, a[account].UserBilled)
					} else {
						require.Zero(t, a[account].Requests)
					}
				}
			}
			check()
			for _, mode := range []string{UsageLogModeFull, UsageLogModeOff} {
				db.SetUsageLogConfig(mode, 1000, 300)
				for i, code := range []int{200, 499, 500, 429, 200, 502} {
					in := meteringInput(key, id)
					in.StatusCode = code
					in.DurationMs = 1100 + i
					if i == 4 {
						in.InternalReason = "internal"
					}
					if i == 5 {
						in.IsRetryAttempt = true
					}
					require.NoError(t, db.InsertUsageLog(ctx, &in))
				}
				db.FlushUsageLogs()
			}
			check()
			for _, source := range []string{"usage_logs", "usage_metering"} {
				_, err = db.conn.ExecContext(ctx, "UPDATE "+source+" SET credential_generation=1234 WHERE status_code=500")
				require.NoError(t, err)
				_, err = db.conn.ExecContext(ctx, "UPDATE "+source+" SET account_id=997, credential_generation=132, created_at=$1 WHERE status_code=429", db.timeArg(time.Now().Add(-36*time.Hour)))
				require.NoError(t, err)
			}
			check()
			require.NoError(t, db.ClearUsageLogs(ctx))
			check()
		})
	}
}
