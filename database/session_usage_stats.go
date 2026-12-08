package database

import (
	"context"
	"strconv"
	"strings"
	"time"
)

type SessionUsageStats struct {
	WindowCount            int      `json:"window_count"`
	AverageDurationSeconds *float64 `json:"average_duration_seconds"`
}

type SessionUsageUser struct {
	Platform string
	UserID   string
}

func (db *DB) GetNewAPIUsersSessionUsage(ctx context.Context, users []SessionUsageUser) (map[SessionUsageUser]*SessionUsageStats, error) {
	result := make(map[SessionUsageUser]*SessionUsageStats)
	if db == nil {
		return result, nil
	}
	unique := make([]SessionUsageUser, 0, len(users))
	for _, user := range users {
		user.Platform, user.UserID = strings.TrimSpace(user.Platform), strings.TrimSpace(user.UserID)
		if user.Platform == "" || user.UserID == "" {
			continue
		}
		if _, exists := result[user]; !exists {
			result[user] = &SessionUsageStats{}
			unique = append(unique, user)
		}
	}
	for start := 0; start < len(unique); start += 200 {
		batch := unique[start:min(start+200, len(unique))]
		values := make([]string, 0, len(batch))
		args := make([]any, 0, len(batch)*2)
		for _, user := range batch {
			values = append(values, "($"+strconv.Itoa(len(args)+1)+",$"+strconv.Itoa(len(args)+2)+")")
			args = append(args, user.Platform, user.UserID)
		}
		rows, err := db.conn.QueryContext(ctx, `WITH requested(platform,user_id) AS (VALUES `+strings.Join(values, ",")+`)
			SELECT requested.platform, requested.user_id, COUNT(o.period_id), AVG(`+db.sessionObservationDurationSQL()+`)
			FROM requested LEFT JOIN account_session_usage_periods o
			ON o.newapi_platform=requested.platform AND o.newapi_user_id=requested.user_id
			GROUP BY requested.platform, requested.user_id`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var user SessionUsageUser
			stats := &SessionUsageStats{}
			if err := rows.Scan(&user.Platform, &user.UserID, &stats.WindowCount, &stats.AverageDurationSeconds); err != nil {
				rows.Close()
				return nil, err
			}
			result[user] = stats
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

type AccountSessionSummary struct {
	AccountCount           int        `json:"account_count"`
	AverageWindows24h      float64    `json:"average_windows_24h"`
	AverageUniqueUsers     float64    `json:"average_unique_users"`
	AverageWindowsTotal    float64    `json:"average_windows_total"`
	AverageDurationSeconds *float64   `json:"average_duration_seconds"`
	LatestAt               *time.Time `json:"latest_at,omitempty"`
}

func (db *DB) sessionObservationDurationSQL() string {
	difference := `(julianday(o.last_seen) - julianday(o.first_seen)) * 86400.0`
	if db.driver == "postgres" {
		difference = `EXTRACT(EPOCH FROM (o.last_seen - o.first_seen))`
	}
	return `CASE WHEN o.session_hash IS NULL THEN NULL WHEN o.last_seen > o.first_seen THEN ` + difference + ` ELSE 0.0 END`
}

func (db *DB) GetNewAPIUserSessionUsage(ctx context.Context, platform, userID string) (*SessionUsageStats, error) {
	result := &SessionUsageStats{}
	if db == nil || strings.TrimSpace(platform) == "" || strings.TrimSpace(userID) == "" {
		return result, nil
	}
	err := db.conn.QueryRowContext(ctx, `SELECT COUNT(*), AVG(`+db.sessionObservationDurationSQL()+`)
		FROM account_session_usage_periods o WHERE o.newapi_platform=$1 AND o.newapi_user_id=$2`,
		strings.TrimSpace(platform), strings.TrimSpace(userID)).Scan(&result.WindowCount, &result.AverageDurationSeconds)
	return result, err
}

func (db *DB) GetAccountSessionSummary(ctx context.Context, query PromptRiskProfileQuery) (*AccountSessionSummary, error) {
	result := &AccountSessionSummary{}
	if db == nil {
		return result, nil
	}
	where, args, valid := accountStatusProfileFilter(query)
	if !valid {
		return result, nil
	}
	args = append(args, time.Now().UTC().Add(-24*time.Hour))
	cutoff := "$" + strconv.Itoa(len(args))
	var latestRaw any
	// Aggregate each source once. Joining raw observations with raw periods
	// would multiply counts; two correlated period scans per account also make
	// an unpaginated summary expensive when the account list grows.
	err := db.conn.QueryRowContext(ctx, `WITH selected_accounts AS (
		SELECT a.id FROM accounts a WHERE `+where+`
	), observation_stats AS (
		SELECT o.account_id, COUNT(o.session_hash) AS windows_total,
			SUM(CASE WHEN o.first_seen >= `+cutoff+` THEN 1 ELSE 0 END) AS windows_24h,
			COUNT(DISTINCT CASE WHEN o.newapi_user_id<>'' THEN o.newapi_platform || ':' || o.newapi_user_id END) AS unique_users,
			MAX(o.last_seen) AS latest_at
		FROM account_session_observations o JOIN selected_accounts a ON a.id=o.account_id
		GROUP BY o.account_id
	), duration_stats AS (
		SELECT o.account_id, SUM(`+db.sessionObservationDurationSQL()+`) AS duration_seconds,
			COUNT(`+db.sessionObservationDurationSQL()+`) AS duration_samples
		FROM account_session_usage_periods o JOIN selected_accounts a ON a.id=o.account_id
		GROUP BY o.account_id
	)
	SELECT COUNT(*), COALESCE(AVG(COALESCE(o.windows_24h,0)),0),
		COALESCE(AVG(COALESCE(o.unique_users,0)),0), COALESCE(AVG(COALESCE(o.windows_total,0)),0),
		SUM(d.duration_seconds) * 1.0 / NULLIF(SUM(d.duration_samples),0), MAX(o.latest_at)
	FROM selected_accounts a LEFT JOIN observation_stats o ON o.account_id=a.id
	LEFT JOIN duration_stats d ON d.account_id=a.id`, args...).Scan(
		&result.AccountCount, &result.AverageWindows24h, &result.AverageUniqueUsers,
		&result.AverageWindowsTotal, &result.AverageDurationSeconds, &latestRaw)
	if err != nil {
		return nil, err
	}
	if latestRaw != nil {
		latest, parseErr := parseDBTimeValue(latestRaw)
		if parseErr != nil {
			return nil, parseErr
		}
		result.LatestAt = &latest
	}
	return result, nil
}
