package database

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUsageLogStatsExactCutoffAndStoredPrices(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, _ := meteringTestDB(t, driver)
			ctx := t.Context()
			accountID, err := db.InsertAccount(ctx, "fresh fixture", "fixture-token", "")
			require.NoError(t, err)
			end := time.Now().UTC().Truncate(time.Second)
			start := end.Add(-time.Hour)

			for _, row := range []struct {
				at            time.Time
				status        int
				account, user float64
			}{
				{start.Add(-time.Second), 200, 30, 30},
				{start, 200, .10, .08},
				{end, 598, .20, .20},
				{end.Add(time.Second), 200, 40, 40},
			} {
				_, err := db.conn.ExecContext(ctx, `INSERT INTO usage_logs
					(account_id,created_at,status_code,model,channel,user_billed,account_billed,output_tokens)
					VALUES ($1,$2,$3,'gpt-6.2-astra','codex',$4,$5,5000)`,
					accountID, db.timeArg(row.at), row.status, row.user, row.account)
				require.NoError(t, err)
			}

			filter := UsageLogFilter{Start: start, End: end, Channel: "codex", Page: 1, PageSize: 10}
			for _, scoped := range []bool{false, true} {
				if scoped {
					filter.AccountID = &accountID
					filter.Model = "gpt-6.2-astra"
				}
				stats, err := db.GetUsageLogStats(ctx, filter, true)
				require.NoError(t, err)
				page, err := db.ListUsageLogsByTimeRangePaged(ctx, filter)
				require.NoError(t, err)
				require.Equal(t, scoped, stats.FilteredLogs)
				require.EqualValues(t, 2, stats.TodayRequests)
				require.EqualValues(t, stats.TodayRequests, page.Total)
				require.InDelta(t, .28, stats.TodayUserBilled, 1e-9)
				require.InDelta(t, .30, stats.TodayAccountBilled, 1e-9)
				require.InDelta(t, stats.TodayUserBilled, page.Logs[0].UserBilled+page.Logs[1].UserBilled, 1e-9)
				require.Len(t, stats.ModelStats, 1)
				require.InDelta(t, .28, stats.ModelStats[0].UserBilled, 1e-9)
			}
			// The dashboard API keeps its established half-open range.
			stats, err := db.GetUsageStatsSummary(ctx, start, end, "codex")
			require.NoError(t, err)
			require.EqualValues(t, 1, stats.TodayRequests)
			require.InDelta(t, .08, stats.TodayUserBilled, 1e-9)
		})
	}
}
