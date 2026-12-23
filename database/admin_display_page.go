package database

import (
	"context"
	"errors"
	"time"
)

// AccountPageDisplayUsage is the read-only detail panel for a visible page.
// It never serves admission or charging. In particular, only the admin read
// combines retry-inclusive spending with generation-specific usage.
type AccountPageDisplayUsage struct {
	Counts map[int64]*AccountRequestCount
	Ranges AccountPageTimeRanges
	Models map[int64]map[string]AccountModelCount
	Billed map[AccountBillingWindowKey]AccountBilledWindowSnapshot
}

// GetAccountPageDisplayUsage batches a bounded PostgreSQL page. Resolve and
// recheck the same anchors as the canonical billing read. A changed window
// discards *all* rows of the attempt before the resolver retries.
func (db *DB) GetAccountPageDisplayUsage(ctx context.Context, ids []int64, now time.Time, input []AccountBillingWindow) (AccountPageDisplayUsage, error) {
	var page AccountPageDisplayUsage
	ids = positiveUniqueIDs(ids)
	if db.isSQLite() || len(ids) == 0 || len(ids) > accountRequestCountBreakdownMaxIDs {
		return page, errors.New("expected a bounded PostgreSQL account page")
	}
	windows, err := normalizeAccountBillingWindows(input)
	if err != nil {
		return page, err
	}
	// Reject inconsistent inputs before the canonical resolver registers
	// any new anchor. A page must never advance another account's window.
	members := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		members[id] = struct{}{}
	}
	for _, w := range windows {
		if _, ok := members[w.AccountID]; !ok {
			return page, errors.New("billing account outside display page")
		}
	}
	load := func(ctx context.Context, resolved []resolvedAccountBillingWindow, costs map[AccountBillingWindowKey]float64) error {
		next, err := db.readDisplayUsage(ctx, ids, now, resolved, costs)
		if err == nil {
			page = next
		}
		return err
	}
	if len(windows) == 0 {
		err = load(ctx, nil, nil)
		return page, err
	}
	bills, err := db.accountBilledWindowSnapshots(ctx, windows, load)
	if err != nil {
		return AccountPageDisplayUsage{}, err
	}
	page.Billed = bills
	return page, nil
}

// One live scan for the five-hour, seven-day and calendar totals, today's
// per-model counts, seven-day request breakdown and both anchored costs. Archived totals are included in
// this statement to avoid double counting rows moved during a log clear.
// The billing resolver adds archived spending separately, exactly once.
func (db *DB) readDisplayUsage(ctx context.Context, ids []int64, now time.Time, windows []resolvedAccountBillingWindow, costs map[AccountBillingWindowKey]float64) (AccountPageDisplayUsage, error) {
	var page AccountPageDisplayUsage
	pairs, earliest, _ := displayWindowPairs(windows, ids)
	short, long, today := now.Add(-5*time.Hour), now.AddDate(0, 0, -7), StartOfDay(now)
	if earliest.IsZero() || long.Before(earliest) {
		earliest = long
	}
	hour := func(t time.Time) int64 { return t.UTC().Unix() / 3600 * 3600 }
	args := []any{short, long, today, hour(short), hour(long), hour(today), earliest, postgresInt8Array(ids)}
	// The join to windows already restricts every event to a requested ID.
	// Keep an explicit index condition for small selective pages only. A wide
	// bigint ANY array on the integer event column can rescan the ID list for
	// every row of a sequential scan.
	filter := ""
	if len(ids) < 32 {
		filter = "account_id=ANY($8::bigint[]) AND "
	}
	source := aggregateAccountPageSources(func(table string) string {
		return `SELECT account_id,credential_generation,created_at,status_code,first_token_ms,
    COALESCE(NULLIF(effective_model,''),NULLIF(model,''),'unknown') AS model_name, CASE WHEN status_code>=400 THEN status_code ELSE 0 END AS code,
    total_tokens,account_billed,user_billed,` + db.endUserUsageLogPredicate() + ` AS customer,
    ` + db.nonRetryUsageLogPredicate() + ` AS primary_event
   FROM ` + table + ` WHERE ` + filter + `created_at >= $7 AND status_code<>499`
	})
	// Receipt cost includes retries and older credential generations. Rolling
	// usage excludes both. Today's account panels also include internal work
	// from the current credential, as GetAccountPageTimeRanges does.
	q := displayWindowsCTE(pairs, &args) + `, events AS (
    SELECT u.*,w.short_start,w.short_end,w.long_start,w.long_end,
     (u.primary_event AND (COALESCE(u.credential_generation,0)=0 OR
        a.credential_generation IS NULL OR a.credential_generation=u.credential_generation)) AS current_event
    FROM (` + source + `) u JOIN windows w ON w.account_id=u.account_id
    LEFT JOIN accounts a ON a.id=u.account_id
   ), measured AS (
    SELECT *,
     (current_event AND customer AND created_at>=$1) AS in_short,
     (current_event AND customer AND created_at>=$2) AS in_long,
     (current_event AND created_at>=$3) AS in_day,(customer AND created_at >= $2) AS counted
    FROM events
   )
   SELECT account_id,model_name,code,FALSE,BOOL_OR(in_long),BOOL_OR(in_day),
    COUNT(*) FILTER (WHERE counted AND status_code<400 AND primary_event),
    COUNT(*) FILTER (WHERE counted AND status_code>=400 AND primary_event),
    COUNT(*) FILTER (WHERE counted AND status_code>=400 AND NOT primary_event),
    COUNT(*) FILTER (WHERE counted AND status_code=429 AND COALESCE(created_at >=
     (SELECT rate_limit_badge_cleared_at FROM usage_stats_baseline WHERE id=1), TRUE)),
    COUNT(*) FILTER (WHERE in_short),COALESCE(SUM(total_tokens) FILTER (WHERE in_short),0),
    COALESCE(SUM(account_billed) FILTER (WHERE in_short),0),COALESCE(SUM(user_billed) FILTER (WHERE in_short),0),
    COUNT(*) FILTER (WHERE in_long),COALESCE(SUM(total_tokens) FILTER (WHERE in_long),0),
    COALESCE(SUM(account_billed) FILTER (WHERE in_long),0),COALESCE(SUM(user_billed) FILTER (WHERE in_long),0),
    COUNT(*) FILTER (WHERE in_day),COALESCE(SUM(total_tokens) FILTER (WHERE in_day),0),
    COALESCE(SUM(account_billed) FILTER (WHERE in_day),0),COALESCE(SUM(user_billed) FILTER (WHERE in_day),0),
    COUNT(*) FILTER (WHERE in_day AND status_code<400),COALESCE(SUM(first_token_ms) FILTER (WHERE in_day),0),COUNT(NULLIF(first_token_ms,0)) FILTER (WHERE in_day),
    COALESCE(SUM(account_billed) FILTER (WHERE customer AND created_at>=short_start AND created_at<short_end),0),
    COALESCE(SUM(account_billed) FILTER (WHERE customer AND created_at>=long_start AND created_at<long_end),0)
   FROM measured GROUP BY 1,2,3
   UNION ALL
   SELECT account_id,model,status_code,TRUE,BOOL_OR(bucket_start>=$4),BOOL_OR(bucket_start>=$6),
    SUM(success_requests),SUM(nonretry_error_requests),SUM(retry_error_requests),0,
    COALESCE(SUM(end_user_requests) FILTER (WHERE bucket_start>=$4),0),COALESCE(SUM(end_user_tokens) FILTER (WHERE bucket_start>=$4),0),
    COALESCE(SUM(end_user_account_billed) FILTER (WHERE bucket_start>=$4),0),COALESCE(SUM(end_user_user_billed) FILTER (WHERE bucket_start>=$4),0),
    COALESCE(SUM(end_user_requests),0),COALESCE(SUM(end_user_tokens),0),COALESCE(SUM(end_user_account_billed),0),COALESCE(SUM(end_user_user_billed),0),
    COALESCE(SUM(end_user_requests) FILTER (WHERE bucket_start>=$6),0),COALESCE(SUM(end_user_tokens) FILTER (WHERE bucket_start>=$6),0),
    COALESCE(SUM(end_user_account_billed) FILTER (WHERE bucket_start>=$6),0),COALESCE(SUM(end_user_user_billed) FILTER (WHERE bucket_start>=$6),0),
    COALESCE(SUM(success_requests) FILTER (WHERE bucket_start>=$6),0),0,0,0,0
   FROM usage_account_hourly_rollups WHERE bucket_start>=$5 AND account_id=ANY($8::bigint[]) GROUP BY 1,2,3`
	rows, err := db.conn.QueryContext(ctx, q, args...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	page.Ranges = AccountPageTimeRanges{
		Short: make(map[int64]*AccountTimeRangeUsage, len(ids)), Long: make(map[int64]*AccountTimeRangeUsage, len(ids)), Today: make(map[int64]*AccountTimeRangeUsage, len(ids)),
	}
	// Combine latency samples across status codes. Archive rows have no
	// corresponding live samples and must not dilute a model's mean.
	type modelKey struct {
		id   int64
		name string
	}
	type latency struct{ ms, n int64 }
	samples := make(map[modelKey]latency)
	page.Counts = make(map[int64]*AccountRequestCount, len(ids))
	page.Models = make(map[int64]map[string]AccountModelCount, len(ids))
	for rows.Next() {
		var id, success, okCount, failed, retried, limited int64
		var code int
		var name string
		var archived, hasShort, hasDay bool
		var first latency
		var s, l, d AccountTimeRangeUsage
		var costShort, costLong float64
		if err := rows.Scan(&id, &name, &code, &archived, &hasShort, &hasDay,
			&okCount, &failed, &retried, &limited,
			&s.Requests, &s.Tokens, &s.AccountBilled, &s.UserBilled, &l.Requests, &l.Tokens, &l.AccountBilled, &l.UserBilled,
			&d.Requests, &d.Tokens, &d.AccountBilled, &d.UserBilled, &success, &first.ms, &first.n, &costShort, &costLong); err != nil {
			return AccountPageDisplayUsage{}, err
		}
		addRequestBreakdown(page.Counts, id, name, code, okCount, failed, retried, limited)
		s.AccountID, l.AccountID, d.AccountID = id, id, id
		if hasShort {
			addAccountTimeRangeUsage(page.Ranges.Short, s)
		}
		if archived || l.Requests > 0 {
			addAccountTimeRangeUsage(page.Ranges.Long, l)
		}
		if hasDay {
			addAccountTimeRangeUsage(page.Ranges.Today, d)
			if page.Models[id] == nil {
				page.Models[id] = make(map[string]AccountModelCount)
			}
			model := page.Models[id][name]
			model.Requests += d.Requests
			model.Success += success
			if first.n > 0 {
				k := modelKey{id, name}
				total := samples[k]
				total.ms += first.ms
				total.n += first.n
				samples[k] = total
				model.AvgFirstTokenMs = float64(total.ms) / float64(total.n)
			}
			page.Models[id][name] = model
		}
		if !archived {
			sk := AccountBillingWindowKey{AccountID: id, Kind: AccountBillingWindow5h}
			lk := AccountBillingWindowKey{AccountID: id, Kind: AccountBillingWindowLong}
			if _, ok := costs[sk]; ok {
				costs[sk] += costShort
			}
			if _, ok := costs[lk]; ok {
				costs[lk] += costLong
			}
		}
	}
	return page, rows.Err()
}
