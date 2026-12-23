package database

import (
	"context"
	"time"
)

// GetOpsUsageSummary projects only the six live/admin counters displayed in
// the overview. Avoid loading or rebuilding the lifetime billing rollup here.
// Read archived and live rows in one statement so a concurrent archive can't
// count an event twice. As in GetUsageStats, RPM/TPM and mean duration use
// live rows, and the day totals/error rate include archived traffic.
func (db *DB) GetOpsUsageSummary(ctx context.Context, now time.Time) (*UsageStats, error) {
	start := StartOfDay(now)
	q := `WITH live AS (
  SELECT COUNT(*) AS requests, COALESCE(SUM(total_tokens),0) AS tokens,
    COUNT(*) FILTER (WHERE status_code>=400) AS errors,
    COUNT(*) FILTER (WHERE created_at >= $2) AS rpm,
    COALESCE(SUM(total_tokens) FILTER (WHERE created_at >= $2),0) AS tpm,
    COALESCE(AVG(duration_ms),0) AS avg_ms
  FROM usage_metered_events
  WHERE created_at >= $1 AND status_code <> 499 AND ` + db.endUserUsageLogPredicate() + `
 ), archived AS (
  SELECT COALESCE(SUM(requests),0) AS requests,
    COALESCE(SUM(total_tokens),0) AS tokens, COALESCE(SUM(error_requests),0) AS errors
  FROM usage_account_hourly_rollups WHERE bucket_start >= $3 AND status_code <> 499
 )
 SELECT live.requests+archived.requests, live.tokens+archived.tokens,
        live.errors+archived.errors, live.rpm, live.tpm, live.avg_ms FROM live CROSS JOIN archived`
	var stats UsageStats
	var failures int64
	err := db.conn.QueryRowContext(ctx, q, db.timeArg(start), db.timeArg(now.Add(-time.Minute)), start.UTC().Unix()/3600*3600).Scan(
		&stats.TodayRequests, &stats.TodayTokens, &failures, &stats.RPM, &stats.TPM, &stats.AvgDurationMs)
	if err != nil {
		return nil, err
	}
	if stats.TodayRequests > 0 {
		stats.ErrorRate = float64(failures) / float64(stats.TodayRequests) * 100
	}
	return &stats, nil
}

// Group first. The correlated credential check on individual events used to
// prevent PostgreSQL from doing partial aggregation in parallel. Applying
// the identical generation condition to each group avoids sorting every
// event in the window and retains records for deleted accounts. SQLite keeps
// the original query, which uses its timestamp index directly.
func (db *DB) fullAccountWindowQuery() string {
	return `WITH grouped AS (
  SELECT account_id,credential_generation,
   COUNT(*) FILTER (WHERE created_at >= $1) AS short_requests,
   SUM(total_tokens) FILTER (WHERE created_at >= $1) AS short_tokens,
   SUM(account_billed) FILTER (WHERE created_at >= $1) AS short_account,
   SUM(user_billed) FILTER (WHERE created_at >= $1) AS short_user,
   COUNT(*) AS requests, SUM(total_tokens) AS tokens,
   SUM(account_billed) AS account_cost,SUM(user_billed) AS user_cost
  FROM usage_metered_events
  WHERE created_at >= $2 AND status_code <> 499 AND ` + db.nonRetryUsageLogPredicate() + ` AND ` + db.endUserUsageLogPredicate() + `
  GROUP BY account_id,credential_generation
 )
 SELECT u.account_id,
  SUM(u.short_requests),COALESCE(SUM(u.short_tokens),0),COALESCE(SUM(u.short_account),0),COALESCE(SUM(u.short_user),0),
  SUM(u.requests),COALESCE(SUM(u.tokens),0),COALESCE(SUM(u.account_cost),0),COALESCE(SUM(u.user_cost),0)
 FROM grouped u LEFT JOIN accounts a ON a.id=u.account_id
 WHERE COALESCE(u.credential_generation,0)=0 OR a.credential_generation IS NULL OR u.credential_generation=a.credential_generation
 GROUP BY u.account_id`
}

// Compute one row per UTC bucket and model before deriving the timeline
// and ranking. PostgreSQL can partially aggregate the first stage in each
// worker instead of sorting millions of ledger events for GROUPING SETS.
// Project both sources of usage_metered_events before combining them so the
// planner estimates the projected dimensions, not distinct raw timestamps.
// Keep SUM and COUNT separate to preserve the weighted mean and NULLs.
func (db *DB) adminChartQuery(byChannel bool) string {
	channelClause := ""
	if byChannel {
		channelClause = " AND channel = $4"
	}
	source := aggregateAccountPageSources(func(table string) string {
		return `SELECT date_bin(make_interval(mins => $3::integer), created_at, TIMESTAMPTZ 'epoch') AS bucket,
    COALESCE(NULLIF(effective_model,''), NULLIF(model,''), 'unknown') AS model_name,
    duration_ms, input_tokens, output_tokens, reasoning_tokens, cached_tokens, status_code, prompt_tokens, cache_sample_reported
   FROM ` + table + `
   WHERE created_at >= $1 AND created_at < $2 AND status_code <> 499
    AND ` + db.endUserUsageLogPredicate() + channelClause
	})
	return `WITH points AS (
   SELECT bucket, model_name, COUNT(*) AS requests,
     SUM(duration_ms) AS duration_sum, COUNT(duration_ms) AS duration_count,
     SUM(input_tokens) AS inputs, SUM(output_tokens) AS outputs,
     SUM(reasoning_tokens) AS reasoning, SUM(cached_tokens) AS cached,
     SUM(` + cacheInputSQL + `) FILTER (WHERE cache_sample_reported) AS sample_input,
     SUM(cached_tokens) FILTER (WHERE cache_sample_reported) AS sample_read,
     COUNT(*) FILTER (WHERE status_code >= 400 AND status_code < 500) AS errors_4xx,
     COUNT(*) FILTER (WHERE status_code >= 500 AND status_code < 600) AS errors_5xx
   FROM (` + source + `) filtered GROUP BY 1,2
  )
  SELECT CASE WHEN GROUPING(bucket) = 0 THEN 'timeline' ELSE 'model' END AS row_kind,
    CASE WHEN GROUPING(bucket) = 0
      THEN TO_CHAR(bucket AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
      ELSE model_name END AS row_key,
    SUM(requests) AS requests,
    COALESCE(SUM(duration_sum) / NULLIF(SUM(duration_count),0), 0) AS avg_latency,
    COALESCE(SUM(inputs),0), COALESCE(SUM(outputs),0),
    COALESCE(SUM(reasoning),0), COALESCE(SUM(cached),0),
    SUM(errors_4xx), SUM(errors_5xx), COALESCE(SUM(sample_input),0), COALESCE(SUM(sample_read),0)
  FROM points
  GROUP BY GROUPING SETS ((bucket), (model_name))
  ORDER BY GROUPING(bucket), bucket, requests DESC, row_key`
}

// GetAccountAllowanceBurn returns only the AccountBilled projection used by
// the pool's burn-rate card. Match GetAccountUsageSinceByIDs exactly, including
// internal work, current credential generations and hourly archives.
func (db *DB) GetAccountAllowanceBurn(ctx context.Context, ids []int64, recent, since time.Time) (map[int64]*AccountTimeRangeUsage, map[int64]*AccountTimeRangeUsage, error) {
	ids = positiveUniqueIDs(ids)
	if since.After(recent) {
		since, recent = recent, since
	}
	if db.isSQLite() || len(ids) < 2 || recent.Equal(since) {
		hourly, err := db.GetAccountUsageSinceByIDs(ctx, ids, recent)
		if err != nil || recent.Equal(since) {
			return hourly, hourly, err
		}
		whole, err := db.GetAccountUsageSinceByIDs(ctx, ids, since)
		return hourly, whole, err
	}
	args := []any{recent, since, recent.UTC().Unix() / 3600 * 3600, since.UTC().Unix() / 3600 * 3600}
	idsSQL := db.appendAccountIDFilter(&args, ids)
	q := `WITH grouped AS (
   SELECT account_id,credential_generation,
    SUM(account_billed) FILTER (WHERE created_at>=$1) AS recent,SUM(account_billed) AS cost
   FROM usage_metered_events
   WHERE created_at>=$2 AND status_code<>499 AND ` + db.nonRetryUsageLogPredicate() + " AND " + idsSQL + `
   GROUP BY account_id,credential_generation
  )
  SELECT u.account_id, COALESCE(SUM(u.recent),0), COALESCE(SUM(u.cost),0)
  FROM grouped u LEFT JOIN accounts a ON a.id=u.account_id
  WHERE COALESCE(u.credential_generation,0)=0 OR a.credential_generation IS NULL OR a.credential_generation=u.credential_generation
  GROUP BY u.account_id
  UNION ALL
  SELECT account_id,COALESCE(SUM(end_user_account_billed) FILTER (WHERE bucket_start>=$3),0),
         COALESCE(SUM(end_user_account_billed),0)
  FROM usage_account_hourly_rollups WHERE bucket_start>=$4 AND ` + idsSQL + ` GROUP BY account_id`
	rows, err := db.conn.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	hourly := make(map[int64]*AccountTimeRangeUsage, len(ids))
	whole := make(map[int64]*AccountTimeRangeUsage, len(ids))
	for rows.Next() {
		var id int64
		var hour, window float64
		if err := rows.Scan(&id, &hour, &window); err != nil {
			return nil, nil, err
		}
		addAccountTimeRangeUsage(hourly, AccountTimeRangeUsage{AccountID: id, AccountBilled: hour})
		addAccountTimeRangeUsage(whole, AccountTimeRangeUsage{AccountID: id, AccountBilled: window})
	}
	return hourly, whole, rows.Err()
}
