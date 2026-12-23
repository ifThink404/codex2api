package database

import (
	"context"
	"strings"
	"time"
)

// The account is left joined once per requested ID. Missing accounts, NULL and
// generation zero keep the compatibility semantics of currentAccountUsageGenerationPredicate.
const pageAccountGenerationFilter = `(usage_logs.credential_generation IS NULL OR usage_logs.credential_generation=0
	OR a.credential_generation IS NULL OR usage_logs.credential_generation=a.credential_generation)`

// AccountPageTimeRanges contains the three rolling/calendar totals on a visible
// page. Today's live totals historically include current-generation internal
// events; the 5h and 7d columns exclude them. Archive rows use end_user totals.
type AccountPageTimeRanges struct {
	Short map[int64]*AccountTimeRangeUsage
	Long  map[int64]*AccountTimeRangeUsage
	Today map[int64]*AccountTimeRangeUsage
}

func (db *DB) GetAccountPageTimeRanges(ctx context.Context, ids []int64, now time.Time) (AccountPageTimeRanges, error) {
	ids = positiveUniqueIDs(ids)
	ranges := AccountPageTimeRanges{
		Short: make(map[int64]*AccountTimeRangeUsage, len(ids)),
		Long:  make(map[int64]*AccountTimeRangeUsage, len(ids)),
		Today: make(map[int64]*AccountTimeRangeUsage, len(ids)),
	}
	if len(ids) == 0 {
		return ranges, nil
	}
	short, long, today := now.Add(-5*time.Hour), now.AddDate(0, 0, -7), StartOfDay(now)
	hour := func(t time.Time) int64 { return t.Unix() / 3600 * 3600 }
	args := []interface{}{db.timeArg(short), db.timeArg(long), db.timeArg(today), hour(short), hour(long), hour(today)}
	idsSQL := db.appendAccountIDFilter(&args, ids)
	total := func(predicate, count, tokens, account, user string) string {
		aggregate := func(expr string) string { return "COALESCE(" + expr + " FILTER (WHERE " + predicate + "),0)" }
		return strings.Join([]string{
			aggregate(count), aggregate("SUM(" + tokens + ")"),
			aggregate("SUM(" + account + ")"), aggregate("SUM(" + user + ")"),
		}, ",")
	}
	live := func(predicate string) string {
		return total(predicate, "COUNT(*)", "total_tokens", "account_billed", "user_billed")
	}
	archived := func(predicate string) string {
		return total(predicate, "SUM(end_user_requests)", "end_user_tokens", "end_user_account_billed", "end_user_user_billed")
	}
	// Keep both sources in one statement so a concurrent archive cannot move
	// an event from one aggregate to the next between reads.
	totals := "MAX(CASE WHEN end_user THEN 1 ELSE 0 END),MAX(CASE WHEN created_at >= $3 THEN 1 ELSE 0 END)," +
		live("end_user AND created_at >= $1") + "," + live("end_user") + "," + live("created_at >= $3")
	columns := `SELECT usage_logs.account_id,usage_logs.created_at,total_tokens,account_billed,user_billed,` + db.endUserUsageLogPredicate() + ` AS end_user FROM `
	filter := " WHERE usage_logs.created_at >= $2 AND status_code <> 499 AND " + db.nonRetryUsageLogPredicate() + " AND "
	events := columns + "usage_metered_events AS usage_logs" + filter
	liveQuery := "SELECT account_id,0," + totals + " FROM (" + events + db.currentAccountUsageGenerationPredicate() + " AND " + idsSQL + ") e GROUP BY account_id"
	if !db.isSQLite() && len(ids) == 1 {
		liveQuery = `SELECT p.id,0,v.* FROM unnest($7::bigint[]) p(id) LEFT JOIN accounts a ON a.id=p.id
			CROSS JOIN LATERAL (SELECT ` + totals + " FROM (" + events + pageAccountGenerationFilter + ` AND usage_logs.account_id=p.id) e
			HAVING COUNT(*)>0) v`
	} else if !db.isSQLite() && len(ids) <= accountRequestCountBreakdownMaxIDs {
		liveQuery = aggregateAccountPageSources(func(table string) string {
			source := columns + table + " AS usage_logs LEFT JOIN accounts a ON a.id=usage_logs.account_id" +
				filter + pageAccountGenerationFilter + " AND usage_logs." + idsSQL
			return "SELECT account_id,0," + totals + " FROM (" + source + ") e GROUP BY account_id"
		})
	}
	query := liveQuery + ` UNION ALL
	SELECT account_id,1,MAX(CASE WHEN bucket_start >= $4 THEN 1 ELSE 0 END),MAX(CASE WHEN bucket_start >= $6 THEN 1 ELSE 0 END),` +
		archived("bucket_start >= $4") + "," + archived("TRUE") + "," + archived("bucket_start >= $6") + `
		FROM usage_account_hourly_rollups WHERE bucket_start >= $5 AND ` + idsSQL + ` GROUP BY account_id`
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return ranges, err
	}
	defer rows.Close()
	for rows.Next() {
		var archive, hasShort, hasToday int
		var s, l, d AccountTimeRangeUsage
		if err := rows.Scan(&s.AccountID, &archive, &hasShort, &hasToday,
			&s.Requests, &s.Tokens, &s.AccountBilled, &s.UserBilled,
			&l.Requests, &l.Tokens, &l.AccountBilled, &l.UserBilled,
			&d.Requests, &d.Tokens, &d.AccountBilled, &d.UserBilled); err != nil {
			return ranges, err
		}
		l.AccountID, d.AccountID = s.AccountID, s.AccountID
		// The old live query returned a zero short window when the account
		// had any live usage in the long window; archive-only accounts did not.
		if hasShort != 0 {
			addAccountTimeRangeUsage(ranges.Short, s)
		}
		if archive != 0 || l.Requests > 0 {
			addAccountTimeRangeUsage(ranges.Long, l)
		}
		if hasToday != 0 {
			addAccountTimeRangeUsage(ranges.Today, d)
		}
	}
	return ranges, rows.Err()
}
