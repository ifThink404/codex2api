package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// accountRequestCountBreakdownMaxIDs 是错误码/成功模型拆分的 ID 上限。
// 与管理页单页上限一致。更大的全池刷新仅统计总数。
const accountRequestCountBreakdownMaxIDs = 500

// usage_metered_events combines these two tables with UNION ALL. On a page
// of accounts PostgreSQL can use each table's own column statistics when it
// groups before the union. The caller merges the small per-account results.
func aggregateAccountPageSources(build func(string) string) string {
	return build("usage_logs") + " UNION ALL " + build("usage_metering")
}

const accountCredentialVersions = `COALESCE((SELECT string_agg(id::text || ':' || credential_generation::text, ',' ORDER BY id)
 FROM accounts WHERE id = ANY($1::bigint[])), '')`
const accountAnchorVersions = `COALESCE((SELECT string_agg(account_id::text || ':' || window_kind || ':' || xmin::text, ',' ORDER BY account_id, window_kind)
 FROM usage_account_billing_window_states WHERE account_id = ANY($1::bigint[])), '')`
const accountWindowVersionSuffix = " || '/' || " + accountCredentialVersions + " || '/' || " + accountAnchorVersions

// AccountDisplayWindowVersion is for the timestamped full-list display only.
// Keep credentials, clears, and anchor changes in the key. New metering
// batches are picked up on refresh instead of canceling the running read.
func (db *DB) AccountDisplayWindowVersion(ctx context.Context, ids []int64) (string, error) {
	if db.isSQLite() {
		return "", nil
	}
	scope, revision, err := db.AccountDisplayReadVersions(ctx, ids)
	return scope + "/" + revision, err
}

// AccountDisplayReadVersions separates membership/reset identity from the
// window revision. A canonical read can itself initialize those anchors,
// changing xmin while another client opens the same page.
func (db *DB) AccountDisplayReadVersions(ctx context.Context, ids []int64) (scope, revision string, err error) {
	err = db.conn.QueryRowContext(ctx, `SELECT account_window_read_epoch::text || '/' || `+accountCredentialVersions+", "+accountAnchorVersions+` FROM usage_stats_baseline WHERE id=1`, postgresInt8Array(ids)).Scan(&scope, &revision)
	return
}

// AccountPageStatsVersion identifies committed ledger batches and the state
// used by administrative page reads. The writer already updates the rollup
// state in the same transaction as every metering batch. xmin changes on commit
// even for a late batch with smaller IDs. No new write is needed for caching.
func (db *DB) AccountPageStatsVersion(ctx context.Context, ids []int64, withWindows bool) (string, error) {
	if db.isSQLite() {
		// SQLite has no transaction row version. Only share in-flight reads.
		return "", nil
	}
	query := `SELECT s.xmin::text`
	var args []interface{}
	if withWindows {
		args = []interface{}{postgresInt8Array(ids)}
		query += accountWindowVersionSuffix
	}
	var version string
	err := db.conn.QueryRowContext(ctx, query+` FROM usage_stats_rollup_state s WHERE id=1`, args...).Scan(&version)
	return version, err
}

// appendAccountIDFilter 生成 account_id 的匹配子句并把绑定值追加进 args。
// PostgreSQL 走单个数组参数 `= ANY($n)`:几万账号的全池统计刷新若逐个展开
// 占位符,解析/规划开销随池规模线性放大,且触及扩展协议 65535 个参数的硬上限
// (超过后查询直接报错,统计永久停在刷新中);SQLite 保持逐个占位符。
func (db *DB) appendAccountIDFilter(args *[]interface{}, ids []int64) string {
	if db.isSQLite() {
		placeholders := make([]string, 0, len(ids))
		for _, id := range ids {
			*args = append(*args, id)
			placeholders = append(placeholders, fmt.Sprintf("$%d", len(*args)))
		}
		return "account_id IN (" + strings.Join(placeholders, ",") + ")"
	}
	*args = append(*args, postgresInt8Array(ids))
	return fmt.Sprintf("account_id = ANY($%d)", len(*args))
}

// GetAccountRequestCountsByIDs returns the same seven-day counters as
// GetAccountRequestCounts, but restricts the scan to the visible account page.
// Client cancellations (499) remain in raw logs but are not account failures.
func (db *DB) GetAccountRequestCountsByIDs(ctx context.Context, ids []int64) (map[int64]*AccountRequestCount, error) {
	return db.getAccountRequestCountsByIDs(ctx, ids, true)
}

// GetAccountRequestCountTotalsByIDs 只聚合成功/失败/429 计数,不附带错误码和
// 成功模型拆分。全池分批刷新走这条路径:拆分只给当前页胶囊用,每批再扫两遍
// usage_logs 没有收益。
func (db *DB) GetAccountRequestCountTotalsByIDs(ctx context.Context, ids []int64) (map[int64]*AccountRequestCount, error) {
	return db.getAccountRequestCountsByIDs(ctx, ids, false)
}

func (db *DB) getAccountRequestCountsByIDs(ctx context.Context, ids []int64, withBreakdown bool) (map[int64]*AccountRequestCount, error) {
	result := make(map[int64]*AccountRequestCount, len(ids))
	ids = positiveUniqueIDs(ids)
	if len(ids) == 0 {
		return result, nil
	}
	if withBreakdown && len(ids) <= accountRequestCountBreakdownMaxIDs {
		return db.detailedAccountRequestCounts(ctx, ids)
	}
	retryFalse := "COALESCE(is_retry_attempt, false) = false"
	retryTrue := "COALESCE(is_retry_attempt, false) = true"
	if db.isSQLite() {
		retryFalse = "COALESCE(is_retry_attempt, 0) = 0"
		retryTrue = "COALESCE(is_retry_attempt, 0) = 1"
	}
	args := make([]interface{}, 0, 2)
	args = append(args, db.timeArg(time.Now().AddDate(0, 0, -7)))
	idFilter := db.appendAccountIDFilter(&args, ids)
	query := fmt.Sprintf(`
		SELECT account_id,
			COALESCE(SUM(CASE WHEN status_code < 400 AND %s THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status_code >= 400 AND status_code <> 499 AND %s THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status_code >= 400 AND status_code <> 499 AND %s THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status_code = 429 AND COALESCE(created_at >= (SELECT rate_limit_badge_cleared_at FROM usage_stats_baseline WHERE id=1), TRUE) THEN 1 ELSE 0 END), 0)
		FROM usage_metered_events AS usage_logs
		WHERE created_at >= $1 AND %s AND %s
		GROUP BY account_id`, retryFalse, retryFalse, retryTrue, db.endUserUsageLogPredicate(), idFilter)
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		value := &AccountRequestCount{}
		if err := rows.Scan(&value.AccountID, &value.SuccessCount, &value.ErrorCount, &value.RetryErrorCount, &value.RateLimitAttemptCount); err != nil {
			return nil, err
		}
		result[value.AccountID] = value
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	archivedCounts, err := db.archivedAccountRequestCounts(ctx, time.Now().AddDate(0, 0, -7), ids)
	if err != nil {
		return nil, err
	}
	for _, item := range archivedCounts {
		mergeAccountRequestCount(result, item)
	}
	return result, nil
}

// Each source is aggregated once. Reading live events and archived rows in
// the same statement also keeps a concurrent log clear from counting a row twice.
// A nil set is the legacy all-account view; the paged caller checks empty IDs.
func (db *DB) detailedAccountRequestCounts(ctx context.Context, ids []int64) (map[int64]*AccountRequestCount, error) {
	return db.accountRequestCountsSince(ctx, ids, time.Now().AddDate(0, 0, -7))
}

func (db *DB) accountRequestCountsSince(ctx context.Context, ids []int64, since time.Time) (map[int64]*AccountRequestCount, error) {
	args := []interface{}{db.timeArg(since)}
	idFilter := ""
	if len(ids) > 0 {
		idFilter = " AND " + db.appendAccountIDFilter(&args, ids)
	}
	args = append(args, since.UTC().Unix()/3600*3600)
	fields := `CASE WHEN status_code >= 400 THEN status_code ELSE 0 END,
		CASE WHEN status_code < 400 THEN COALESCE(NULLIF(effective_model,''), NULLIF(model,''), 'unknown') ELSE '' END,
		COUNT(*) FILTER (WHERE status_code < 400 AND COALESCE(is_retry_attempt,false)=false),
		COUNT(*) FILTER (WHERE status_code >= 400 AND status_code <> 499 AND COALESCE(is_retry_attempt,false)=false),
		COUNT(*) FILTER (WHERE status_code >= 400 AND status_code <> 499 AND COALESCE(is_retry_attempt,false)=true),
		COUNT(*) FILTER (WHERE status_code = 429 AND COALESCE(created_at >=
			(SELECT rate_limit_badge_cleared_at FROM usage_stats_baseline WHERE id=1), TRUE))`
	filter := " WHERE created_at >= $1 AND " + db.endUserUsageLogPredicate()
	aggregate := func(table string) string {
		return "SELECT account_id," + fields + " FROM " + table + " AS usage_logs" + filter + idFilter + " GROUP BY 1,2,3"
	}
	liveQuery := aggregate("usage_metered_events")
	if !db.isSQLite() && len(ids) > 1 {
		liveQuery = aggregateAccountPageSources(aggregate)
	} else if !db.isSQLite() && len(ids) == 1 {
		liveQuery = "SELECT p.id,v.* FROM unnest($2::bigint[]) p(id) CROSS JOIN LATERAL (SELECT " + fields +
			" FROM usage_metered_events AS usage_logs" + filter + " AND account_id=p.id GROUP BY 1,2) v"
	}
	query := liveQuery + fmt.Sprintf(` UNION ALL
		SELECT account_id, status_code, model, SUM(success_requests), SUM(nonretry_error_requests), SUM(retry_error_requests), 0
		FROM usage_account_hourly_rollups WHERE bucket_start >= $%d%s GROUP BY account_id,status_code,model`, len(args), idFilter)
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[int64]*AccountRequestCount, len(ids))
	for rows.Next() {
		var id, success, failed, retried, limited int64
		var code int
		var model string
		if err := rows.Scan(&id, &code, &model, &success, &failed, &retried, &limited); err != nil {
			return nil, err
		}
		addRequestBreakdown(result, id, model, code, success, failed, retried, limited)
	}
	return result, rows.Err()
}

func addRequestBreakdown(result map[int64]*AccountRequestCount, id int64, model string, code int, success, failed, retried, limited int64) {
	rc := result[id]
	if rc == nil {
		rc = &AccountRequestCount{AccountID: id}
		result[id] = rc
	}
	rc.SuccessCount += success
	rc.ErrorCount += failed
	rc.RetryErrorCount += retried
	rc.RateLimitAttemptCount += limited
	if success > 0 {
		if rc.SuccessModelCounts == nil {
			rc.SuccessModelCounts = make(map[string]int64)
		}
		rc.SuccessModelCounts[model] += success
	}
	if failed > 0 && code >= 400 {
		if rc.ErrorStatusCounts == nil {
			rc.ErrorStatusCounts = make(map[int]int64)
		}
		rc.ErrorStatusCounts[code] += failed
	}
}

// GetAccountUsageWindowsByIDs computes the list-page usage fields without a
// global seven-day GROUP BY.
func (db *DB) GetAccountUsageWindowsByIDs(ctx context.Context, ids []int64, shortSince, longSince time.Time) (map[int64]*AccountTimeRangeUsage, map[int64]*AccountTimeRangeUsage, error) {
	shortWindow := make(map[int64]*AccountTimeRangeUsage, len(ids))
	longWindow := make(map[int64]*AccountTimeRangeUsage, len(ids))
	ids = positiveUniqueIDs(ids)
	if len(ids) == 0 {
		return shortWindow, longWindow, nil
	}
	if shortSince.Before(longSince) {
		shortSince, longSince = longSince, shortSince
	}
	args := []interface{}{db.timeArg(shortSince), db.timeArg(longSince)}
	idFilter := db.appendAccountIDFilter(&args, ids)
	query := fmt.Sprintf(`SELECT account_id,
		COALESCE(SUM(CASE WHEN created_at >= $1 THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN created_at >= $1 THEN total_tokens ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN created_at >= $1 THEN account_billed ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN created_at >= $1 THEN user_billed ELSE 0 END), 0),
		COUNT(*), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(account_billed), 0), COALESCE(SUM(user_billed), 0)
		FROM usage_metered_events AS usage_logs
		WHERE created_at >= $2 AND status_code <> 499 AND %s AND %s AND %s AND %s
		GROUP BY account_id`, db.nonRetryUsageLogPredicate(), db.currentAccountUsageGenerationPredicate(), db.endUserUsageLogPredicate(), idFilter)
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		shortUsage := &AccountTimeRangeUsage{}
		longUsage := &AccountTimeRangeUsage{}
		if err := rows.Scan(&shortUsage.AccountID, &shortUsage.Requests, &shortUsage.Tokens, &shortUsage.AccountBilled, &shortUsage.UserBilled,
			&longUsage.Requests, &longUsage.Tokens, &longUsage.AccountBilled, &longUsage.UserBilled); err != nil {
			return nil, nil, err
		}
		longUsage.AccountID = shortUsage.AccountID
		shortWindow[shortUsage.AccountID] = shortUsage
		longWindow[longUsage.AccountID] = longUsage
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	archivedShort, err := db.archivedAccountTimeRangeUsage(ctx, shortSince, ids)
	if err != nil {
		return nil, nil, err
	}
	archivedLong, err := db.archivedAccountTimeRangeUsage(ctx, longSince, ids)
	if err != nil {
		return nil, nil, err
	}
	mergeAccountTimeRangeUsage(shortWindow, archivedShort)
	mergeAccountTimeRangeUsage(longWindow, archivedLong)
	return shortWindow, longWindow, nil
}

// GetAccountUsageSinceByIDs aggregates requests/tokens/billing for the given
// accounts since the provided instant. The "today" column includes internal
// live entries belonging to the current credential generation.
func (db *DB) GetAccountUsageSinceByIDs(ctx context.Context, ids []int64, since time.Time) (map[int64]*AccountTimeRangeUsage, error) {
	result := make(map[int64]*AccountTimeRangeUsage, len(ids))
	ids = positiveUniqueIDs(ids)
	if len(ids) == 0 {
		return result, nil
	}
	args := []interface{}{db.timeArg(since)}
	idFilter := db.appendAccountIDFilter(&args, ids)
	fields := `COUNT(*),COALESCE(SUM(total_tokens),0),COALESCE(SUM(account_billed),0),COALESCE(SUM(user_billed),0)`
	source := " FROM usage_metered_events AS usage_logs WHERE created_at >= $1 AND status_code <> 499 AND " + db.nonRetryUsageLogPredicate() + " AND "
	liveQuery := "SELECT account_id," + fields + source + db.currentAccountUsageGenerationPredicate() + " AND " + idFilter + " GROUP BY account_id"
	if !db.isSQLite() && len(ids) <= accountRequestCountBreakdownMaxIDs {
		liveQuery = `SELECT p.id,v.* FROM unnest($2::bigint[]) p(id) LEFT JOIN accounts a ON a.id=p.id
			CROSS JOIN LATERAL (SELECT ` + fields + source + pageAccountGenerationFilter + " AND usage_logs.account_id=p.id HAVING COUNT(*)>0) v"
		if len(ids) > 1 {
			// Aggregate each credential generation before joining the small
			// accounts table. Keep internal events for the current generation.
			liveQuery = `SELECT u.account_id,SUM(u.n),COALESCE(SUM(u.tokens),0),COALESCE(SUM(u.cost),0),COALESCE(SUM(u.billed),0)
    FROM (SELECT account_id,credential_generation,COUNT(*) n,SUM(total_tokens) tokens,SUM(account_billed) cost,SUM(user_billed) billed` + source + idFilter + ` GROUP BY 1,2) u
    LEFT JOIN accounts a ON a.id=u.account_id
    WHERE COALESCE(u.credential_generation,0)=0 OR a.credential_generation IS NULL OR a.credential_generation=u.credential_generation
    GROUP BY u.account_id`
		}
	}
	args = append(args, since.Unix()/3600*3600)
	query := liveQuery + fmt.Sprintf(` UNION ALL SELECT account_id,COALESCE(SUM(end_user_requests),0),COALESCE(SUM(end_user_tokens),0),
		COALESCE(SUM(end_user_account_billed),0),COALESCE(SUM(end_user_user_billed),0)
		FROM usage_account_hourly_rollups WHERE bucket_start >= $%d AND %s GROUP BY account_id`, len(args), idFilter)
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var usage AccountTimeRangeUsage
		if err := rows.Scan(&usage.AccountID, &usage.Requests, &usage.Tokens, &usage.AccountBilled, &usage.UserBilled); err != nil {
			return nil, err
		}
		addAccountTimeRangeUsage(result, usage)
	}
	return result, rows.Err()
}

// GetAccountModelCountsSinceByIDs 按模型拆分指定账号在 since 之后的请求数、成功数与平均首字时长。
// 过滤口径与 GetAccountUsageSinceByIDs 一致，保证浮层合计对得上今日统计数字。
func (db *DB) GetAccountModelCountsSinceByIDs(ctx context.Context, ids []int64, since time.Time) (map[int64]map[string]AccountModelCount, error) {
	result := make(map[int64]map[string]AccountModelCount, len(ids))
	ids = positiveUniqueIDs(ids)
	if len(ids) == 0 {
		return result, nil
	}
	args := []interface{}{db.timeArg(since)}
	idFilter := db.appendAccountIDFilter(&args, ids)
	modelCounts := `COALESCE(NULLIF(effective_model,''),NULLIF(model,''),'unknown'),COUNT(*),
		COUNT(*) FILTER (WHERE status_code<400),COALESCE(AVG(NULLIF(first_token_ms,0)),0)`
	source := " FROM usage_metered_events AS usage_logs WHERE created_at >= $1 AND status_code <> 499 AND " + db.nonRetryUsageLogPredicate() + " AND "
	liveQuery := "SELECT account_id," + modelCounts + source + db.currentAccountUsageGenerationPredicate() + " AND " + idFilter + " GROUP BY 1,2"
	if !db.isSQLite() && len(ids) <= accountRequestCountBreakdownMaxIDs {
		liveQuery = `SELECT p.id,v.* FROM unnest($2::bigint[]) p(id) LEFT JOIN accounts a ON a.id=p.id
			CROSS JOIN LATERAL (SELECT ` + modelCounts + source + pageAccountGenerationFilter + " AND usage_logs.account_id=p.id GROUP BY 1) v"
		if len(ids) > 1 {
			liveQuery = `SELECT usage_logs.account_id,` + modelCounts +
				` FROM usage_metered_events AS usage_logs LEFT JOIN accounts a ON a.id=usage_logs.account_id
    WHERE usage_logs.created_at >= $1 AND status_code <> 499 AND ` + db.nonRetryUsageLogPredicate() + ` AND ` +
				pageAccountGenerationFilter + " AND usage_logs." + idFilter + " GROUP BY 1,2"
		}
	}
	args = append(args, since.Unix()/3600*3600)
	query := liveQuery + fmt.Sprintf(` UNION ALL SELECT account_id,model,COALESCE(SUM(end_user_requests),0),COALESCE(SUM(success_requests),0),NULL
		FROM usage_account_hourly_rollups WHERE bucket_start >= $%d AND %s GROUP BY account_id,model`, len(args), idFilter)
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, requests, success int64
		var model string
		var first sql.NullFloat64
		if err := rows.Scan(&id, &model, &requests, &success, &first); err != nil {
			return nil, err
		}
		if result[id] == nil {
			result[id] = make(map[string]AccountModelCount)
		}
		count := result[id][model]
		count.Requests += requests
		count.Success += success
		// Archived model counts have no matching live latency sample.
		if first.Valid {
			count.AvgFirstTokenMs = first.Float64
		}
		result[id][model] = count
	}
	return result, rows.Err()
}

func positiveUniqueIDs(ids []int64) []int64 {
	seen := make(map[int64]struct{}, len(ids))
	result := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		result = append(result, id)
	}
	return result
}

// AccountWindowReadEpoch changes atomically with an explicit log reset.
// Normal metering batches retain the existing 30-second display cache.
func (db *DB) AccountWindowReadEpoch(ctx context.Context) (int64, error) {
	var n int64
	err := db.conn.QueryRowContext(ctx, `SELECT account_window_read_epoch FROM usage_stats_baseline WHERE id=1`).Scan(&n)
	return n, err
}
