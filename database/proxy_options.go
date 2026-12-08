package database

import "context"

// ProxyOption intentionally omits credentials, risk histories and binding
// aggregates. Editors need only identity and usability to resolve a saved ID.
type ProxyOption struct {
	ID         int64  `json:"id"`
	Label      string `json:"label"`
	Enabled    bool   `json:"enabled"`
	TestIP     string `json:"test_ip"`
	TestStatus string `json:"test_status"`
	PoolType   string `json:"pool_type"`
}

func (db *DB) ListProxyOptions(ctx context.Context, pool string) ([]ProxyOption, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT id,COALESCE(label,''),enabled,COALESCE(test_ip,''),COALESCE(test_status,'untested'),pool_type FROM proxies WHERE pool_type=$1 ORDER BY id`, pool)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]ProxyOption, 0)
	for rows.Next() {
		var p ProxyOption
		if err := rows.Scan(&p.ID, &p.Label, &p.Enabled, &p.TestIP, &p.TestStatus, &p.PoolType); err != nil {
			return nil, err
		}
		result = append(result, p)
	}
	return result, rows.Err()
}

func (db *DB) CountLocalAccountsByProxy(ctx context.Context) (map[int64]int64, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT b.proxy_id,COUNT(*) FROM account_local_proxy_bindings b JOIN accounts a ON a.id=b.account_id WHERE a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted' GROUP BY b.proxy_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[int64]int64)
	for rows.Next() {
		var id, count int64
		if err := rows.Scan(&id, &count); err != nil {
			return nil, err
		}
		result[id] = count
	}
	return result, rows.Err()
}
