package database

import (
	"context"
	"fmt"
	"strings"
)

// ProxyUsageSuccess identifies the node actually used by a completed request.
// URL and pool protect against a delayed result after an edit or reassignment.
type ProxyUsageSuccess struct {
	ID   int64
	URL  string
	Pool string
}

// ConfirmProxyUsage only promotes enabled, untested nodes. It deliberately
// leaves probe IP, geography, latency, bindings and explicit failures alone.
func (db *DB) ConfirmProxyUsage(ctx context.Context, used []ProxyUsageSuccess) (map[int64]bool, error) {
	confirmed := make(map[int64]bool)
	for len(used) > 0 {
		n := min(len(used), 128)
		batch := used[:n]
		used = used[n:]
		var query strings.Builder
		query.WriteString(`UPDATE proxies SET test_status='success' WHERE enabled=TRUE AND COALESCE(test_status,'untested')='untested' AND (`)
		args := make([]any, 0, len(batch)*3)
		for i, node := range batch {
			if i > 0 {
				query.WriteString(" OR ")
			}
			fmt.Fprintf(&query, "(id=$%d AND url=$%d AND pool_type=$%d)", i*3+1, i*3+2, i*3+3)
			args = append(args, node.ID, node.URL, node.Pool)
		}
		query.WriteString(") RETURNING id")
		rows, err := db.conn.QueryContext(ctx, query.String(), args...)
		if err != nil {
			return confirmed, err
		}
		for rows.Next() {
			var id int64
			if err = rows.Scan(&id); err != nil {
				rows.Close()
				return confirmed, err
			}
			confirmed[id] = true
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return confirmed, err
		}
	}
	return confirmed, nil
}
