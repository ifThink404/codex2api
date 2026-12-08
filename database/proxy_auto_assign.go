package database

import (
	"context"
	"sort"
	"strings"
)

func (db *DB) AccountProxyBindings(ctx context.Context, ids []int64) (map[int64]string, error) {
	ids = normalizeIDSlice(ids)
	out := make(map[int64]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := db.conn.QueryContext(ctx, `SELECT id,COALESCE(proxy_url,'') FROM accounts WHERE id IN (`+strings.Join(dbPlaceholders(db.isSQLite(), 1, len(ids)), ",")+`)`, argsFromInt64s(ids)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var u string
		if err := rows.Scan(&id, &u); err != nil {
			return nil, err
		}
		out[id] = u
	}
	return out, rows.Err()
}

// AssignUnboundCodexProxies persists pool choices outside the request path.
// Explicit account/group routes win. Conditional updates preserve manual edits.
func (db *DB) AssignUnboundCodexProxies(ctx context.Context, candidates []string, ids []int64) (map[int64]string, error) {
	assigned := make(map[int64]string)
	if len(candidates) == 0 {
		return assigned, nil
	}
	err := db.withSQLiteWriteLock(ctx, func() error {
		tx, err := db.conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if !db.isSQLite() {
			// The deployment is single-instance; this also serializes concurrent
			// imports against pool reloads if a second process briefly overlaps.
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(187541, 10010)`); err != nil {
				return err
			}
		}
		allowed := make(map[string]bool, len(candidates))
		for _, u := range candidates {
			allowed[strings.TrimSpace(u)] = true
		}
		rows, err := tx.QueryContext(ctx, `SELECT url FROM proxies WHERE pool_type='normal' AND enabled=true AND COALESCE(test_status,'untested')<>'error' ORDER BY id`)
		if err != nil {
			return err
		}
		pool := make([]string, 0, len(candidates))
		for rows.Next() {
			var u string
			if err := rows.Scan(&u); err != nil {
				rows.Close()
				return err
			}
			if allowed[u] {
				pool = append(pool, u)
				delete(allowed, u)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(pool) == 0 {
			return tx.Commit()
		}
		sort.Strings(pool)
		loads := make(map[string]int64, len(pool))
		rows, err = tx.QueryContext(ctx, `SELECT TRIM(proxy_url),COUNT(*) FROM accounts WHERE status<>'deleted' AND COALESCE(error_message,'')<>'deleted' AND TRIM(COALESCE(proxy_url,''))<>'' GROUP BY TRIM(proxy_url)`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var u string
			var n int64
			if err := rows.Scan(&u, &n); err != nil {
				rows.Close()
				return err
			}
			loads[u] = n
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		kind, mode, key := `a.credentials->>'upstream_type'`, `a.credentials->>'auth_mode'`, `a.credentials->>'api_key'`
		if db.isSQLite() {
			kind, mode, key = `json_extract(a.credentials,'$.upstream_type')`, `json_extract(a.credentials,'$.auth_mode')`, `json_extract(a.credentials,'$.api_key')`
		}
		query := `SELECT a.id,COALESCE(a.proxy_url,'') FROM accounts a WHERE a.platform='openai' AND a.type='oauth' AND a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted'
			AND LOWER(COALESCE(` + kind + `,'')) IN ('','codex','siwc') AND COALESCE(` + mode + `,'')<>'agent_identity' AND COALESCE(` + key + `,'')=''
			AND ((TRIM(COALESCE(a.proxy_url,''))='' AND NOT EXISTS (SELECT 1 FROM account_group_members m JOIN account_groups g ON g.id=m.group_id WHERE m.account_id=a.id AND TRIM(COALESCE(g.proxy_urls,'[]')) NOT IN ('','[]'))) OR EXISTS (SELECT 1 FROM proxies p WHERE p.pool_type='normal' AND p.url=TRIM(a.proxy_url) AND (p.enabled=false OR p.test_status='error')))`
		var args []interface{}
		if len(ids) > 0 {
			ids = normalizeIDSlice(ids)
			query += ` AND a.id IN (` + strings.Join(dbPlaceholders(db.isSQLite(), 1, len(ids)), ",") + `)`
			args = argsFromInt64s(ids)
		}
		query += ` ORDER BY a.id`
		if !db.isSQLite() {
			query += ` FOR UPDATE OF a`
		}
		rows, err = tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		pending := make([]int64, 0)
		previous := make(map[int64]string)
		for rows.Next() {
			var id int64
			var oldProxy string
			if err := rows.Scan(&id, &oldProxy); err != nil {
				rows.Close()
				return err
			}
			pending = append(pending, id)
			previous[id] = oldProxy
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, id := range pending {
			best := pool[0]
			for _, u := range pool[1:] {
				if loads[u] < loads[best] {
					best = u
				}
			}
			res, err := tx.ExecContext(ctx, `UPDATE accounts SET proxy_url=$1,updated_at=CURRENT_TIMESTAMP WHERE id=$2 AND COALESCE(proxy_url,'')=$3`, best, id, previous[id])
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n > 0 {
				assigned[id] = best
				loads[best]++
			}
		}
		return tx.Commit()
	})
	if err != nil {
		return nil, err
	}
	return assigned, nil
}
