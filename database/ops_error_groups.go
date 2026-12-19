package database

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Group only error metadata, never request_diagnostics or account credentials.
// Keep the SQL and Go projections identical so list, drill-down and export agree.
func opsErrorGroupColumns(alias string) []string {
	field := func(name string) string { return "COALESCE(" + alias + "." + name + ", '')" }
	message := field("error_message")
	message = "CASE WHEN SUBSTR(" + message + ", 1, 7) = '写回下游失败:' AND SUBSTR(" + message + ", LENGTH(" + message + ") - 10) = 'broken pipe' THEN '写回下游失败: broken pipe' ELSE " + message + " END"
	for _, whitespace := range []string{"\r", "\n", "\t"} {
		message = "REPLACE(" + message + ", '" + whitespace + "', ' ')"
	}
	for range 6 {
		message = "REPLACE(" + message + ", '  ', ' ')"
	}
	return []string{
		"CAST(" + alias + ".status_code AS TEXT)", field("upstream_error_kind"), "TRIM(" + message + ")",
		"COALESCE(NULLIF(" + alias + ".inbound_endpoint, ''), " + alias + ".endpoint, '')",
		field("upstream_endpoint"), field("model"), field("effective_model"), field("channel"),
		"CASE WHEN COALESCE(" + alias + ".via_websocket, false) THEN 'ws' ELSE 'http' END",
	}
}

func OpsErrorSignature(log *UsageLog) string {
	message := log.ErrorMessage
	if strings.HasPrefix(message, "写回下游失败:") && strings.HasSuffix(message, "broken pipe") {
		message = "写回下游失败: broken pipe"
	}
	message = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(message)
	for range 6 {
		message = strings.ReplaceAll(message, "  ", " ")
	}
	endpoint := log.InboundEndpoint
	if endpoint == "" {
		endpoint = log.Endpoint
	}
	transport := "http"
	if log.ViaWebsocket {
		transport = "ws"
	}
	parts := []string{fmt.Sprint(log.StatusCode), log.UpstreamErrorKind, strings.Trim(message, " "), endpoint,
		log.UpstreamEndpoint, log.Model, log.EffectiveModel, log.Channel, transport}
	// Length-prefix fields so a delimiter in a provider message cannot merge groups.
	var key strings.Builder
	for _, part := range parts {
		fmt.Fprintf(&key, "%d:%s", len(part), part)
	}
	digest := sha256.Sum256([]byte(key.String()))
	return hex.EncodeToString(digest[:])
}

type OpsErrorLog struct {
	*UsageLog
	Group *ServiceErrorGroup `json:"group,omitempty"`
}

type OpsErrorPage struct {
	Logs         []OpsErrorLog `json:"logs"`
	Total        int64         `json:"total"`
	TotalRecords int64         `json:"total_records"`
	Grouped      bool          `json:"grouped"`
}

// ListOpsErrorGroups groups all matching records before pagination. Large JSON
// diagnostics are excluded; only this page's representative rows are hydrated.
func (db *DB) ListOpsErrorGroups(ctx context.Context, filter UsageLogFilter) (*OpsErrorPage, error) {
	if filter.Page < 1 {
		filter.Page = 1
	}
	if filter.PageSize < 1 || filter.PageSize > 500 {
		filter.PageSize = 20
	}
	where, args := db.buildUsageLogWhere(filter)
	partition := "PARTITION BY " + strings.Join(opsErrorGroupColumns("u"), ",")
	ranked := `WITH ranked AS (SELECT u.id, u.created_at,
		COUNT(*) OVER (` + partition + `) AS occurrences,
		MIN(u.created_at) OVER (` + partition + `) AS first_seen,
		ROW_NUMBER() OVER (` + partition + ` ORDER BY u.created_at DESC, u.id DESC) AS row_rank
		FROM usage_logs u WHERE ` + where + `) `
	query := ranked + `SELECT id, occurrences, first_seen, created_at, COUNT(*) OVER (), SUM(occurrences) OVER ()
		FROM ranked WHERE row_rank = 1 ORDER BY created_at DESC, id DESC` + fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(args)+1, len(args)+2)
	queryArgs := append(append([]interface{}{}, args...), filter.PageSize, (filter.Page-1)*filter.PageSize)
	rows, err := db.conn.QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, err
	}
	page := &OpsErrorPage{Logs: []OpsErrorLog{}, Grouped: true}
	groups := make(map[int64]*ServiceErrorGroup)
	ids := make([]int64, 0, filter.PageSize)
	for rows.Next() {
		var id int64
		var first, last interface{}
		group := &ServiceErrorGroup{}
		if err = rows.Scan(&id, &group.Count, &first, &last, &page.Total, &page.TotalRecords); err != nil {
			break
		}
		group.FirstSeen, err = parseDBTimeValue(first)
		if err != nil {
			break
		}
		group.LastSeen, err = parseDBTimeValue(last)
		if err != nil {
			break
		}
		groups[id] = group
		ids = append(ids, id)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close() // SQLite can have one connection; close before hydrating the page.
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		if filter.Page > 1 {
			err = db.conn.QueryRowContext(ctx, ranked+`SELECT COUNT(*), COALESCE(SUM(occurrences), 0) FROM ranked WHERE row_rank = 1`, args...).Scan(&page.Total, &page.TotalRecords)
		}
		return page, err
	}
	filter.IDs = ids
	logs, err := db.ListUsageLogsByFilter(ctx, filter)
	if err != nil {
		return nil, err
	}
	for _, log := range logs {
		group := groups[log.ID]
		group.Key = OpsErrorSignature(log)
		page.Logs = append(page.Logs, OpsErrorLog{UsageLog: log, Group: group})
	}
	return page, nil
}
