package database

import (
	"context"
	"database/sql"
	"sort"
)

// SetAccountLocalProxies commits an explicit balance operation atomically.
// It never writes accounts.proxy_url or any normal-pool binding.
func (db *DB) SetAccountLocalProxies(ctx context.Context, assignments map[int64]int64) error {
	if len(assignments) == 0 {
		return nil
	}
	return db.withSQLiteWriteLock(ctx, func() error {
		tx, err := db.conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if !db.isSQLite() {
			if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(187541,10014)`); err != nil {
				return err
			}
		}
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO account_local_proxy_bindings(account_id,proxy_id,manual)
			SELECT a.id,p.id,false FROM accounts a,proxies p
			WHERE a.id=$1 AND p.id=$2 AND p.pool_type='local' AND p.enabled=true AND COALESCE(p.test_status,'untested')<>'error'
			AND a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted'
			ON CONFLICT(account_id) DO UPDATE SET proxy_id=excluded.proxy_id,manual=false`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		ids := make([]int64, 0, len(assignments))
		for id := range assignments {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, id := range ids {
			result, err := stmt.ExecContext(ctx, id, assignments[id])
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if count != 1 {
				return sql.ErrNoRows
			}
		}
		return tx.Commit()
	})
}
