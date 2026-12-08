package database

import (
	"context"
	"database/sql"
	"errors"
	"sort"
)

const ProxyPoolNormal = "normal"
const ProxyPoolLocal = "local"

func ValidProxyPool(pool string) bool {
	return pool == "" || pool == ProxyPoolNormal || pool == ProxyPoolLocal
}

func proxyPoolName(pools []string) string {
	if len(pools) > 0 && pools[0] == ProxyPoolLocal {
		return ProxyPoolLocal
	}
	return ProxyPoolNormal
}

func (db *DB) ensureLocalProxyPoolSchema(ctx context.Context) error {
	if err := db.ensureProxyProbeSchema(ctx); err != nil {
		return err
	}
	if db.isSQLite() {
		if err := db.ensureSQLiteColumn(ctx, "proxies", "pool_type", "TEXT NOT NULL DEFAULT 'normal'"); err != nil {
			return err
		}
	} else if _, err := db.conn.ExecContext(ctx, `ALTER TABLE proxies ADD COLUMN IF NOT EXISTS pool_type TEXT NOT NULL DEFAULT 'normal'`); err != nil {
		return err
	}
	for _, query := range []string{
		`CREATE TABLE IF NOT EXISTS siwc_proxy_pool_settings (pool_type TEXT PRIMARY KEY, exits_per_agent INTEGER NOT NULL DEFAULT 5, enabled BOOLEAN)`,
		`CREATE TABLE IF NOT EXISTS local_proxy_pool_settings (id INTEGER PRIMARY KEY, enabled BOOLEAN NOT NULL DEFAULT false)`,
		`CREATE TABLE IF NOT EXISTS account_local_proxy_bindings (account_id BIGINT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE, proxy_id BIGINT NOT NULL REFERENCES proxies(id) ON DELETE CASCADE, manual BOOLEAN NOT NULL DEFAULT false)`,
		`CREATE INDEX IF NOT EXISTS idx_local_proxy_bindings_proxy ON account_local_proxy_bindings(proxy_id)`,
	} {
		if _, err := db.conn.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	if db.isSQLite() {
		if err := db.ensureSQLiteColumn(ctx, "siwc_proxy_pool_settings", "enabled", "BOOLEAN"); err != nil {
			return err
		}
		// SQLite connections in older installations may not enable foreign_keys.
		// Keep bindings consistent for every proxy/account deletion entry point.
		for _, query := range []string{
			`CREATE TRIGGER IF NOT EXISTS delete_local_proxy_bindings AFTER DELETE ON proxies BEGIN DELETE FROM account_local_proxy_bindings WHERE proxy_id=OLD.id; END`,
			`CREATE TRIGGER IF NOT EXISTS delete_account_local_proxy_binding AFTER DELETE ON accounts BEGIN DELETE FROM account_local_proxy_bindings WHERE account_id=OLD.id; END`,
		} {
			if _, err := db.conn.ExecContext(ctx, query); err != nil {
				return err
			}
		}
	} else if _, err := db.conn.ExecContext(ctx, `ALTER TABLE siwc_proxy_pool_settings ADD COLUMN IF NOT EXISTS enabled BOOLEAN`); err != nil {
		return err
	}
	// Seed each independent switch once from the policy used before the
	// upgrade. Later restarts and changes to either parent pool must not reset it.
	_, err := db.conn.ExecContext(ctx, `INSERT INTO siwc_proxy_pool_settings(pool_type,enabled) VALUES
		('normal',COALESCE((SELECT proxy_pool_enabled FROM system_settings WHERE id=1),false)),
		('local',COALESCE((SELECT enabled FROM local_proxy_pool_settings WHERE id=1),false))
		ON CONFLICT(pool_type) DO UPDATE SET enabled=excluded.enabled WHERE siwc_proxy_pool_settings.enabled IS NULL`)
	return err
}

var ErrProxyPoolConflict = errors.New("该代理地址已属于另一个代理池，请先从原池删除后再添加")

func (db *DB) checkProxyPoolConflict(ctx context.Context, urls []string, pool string) error {
	for _, u := range urls {
		var existing string
		err := db.conn.QueryRowContext(ctx, `SELECT pool_type FROM proxies WHERE url=$1`, u).Scan(&existing)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil && existing != pool {
			return ErrProxyPoolConflict
		}
	}
	return nil
}

func (db *DB) LocalProxyPoolEnabled(ctx context.Context) (bool, error) {
	var enabled bool
	err := db.conn.QueryRowContext(ctx, `SELECT enabled FROM local_proxy_pool_settings WHERE id=1`).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return enabled, err
}

func (db *DB) SetLocalProxyPoolEnabled(ctx context.Context, enabled bool) error {
	return db.withWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO local_proxy_pool_settings(id,enabled) VALUES(1,$1) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled`, enabled); err != nil {
			return err
		}
		return insertSchedulerOutboxEventTx(ctx, tx, SchedulerEntityProxy, 1, "local_proxy_pool_changed")
	})
}

type LocalProxyBinding struct {
	AccountID int64 `json:"account_id"`
	ProxyID   int64 `json:"proxy_id"`
	Manual    bool  `json:"manual"`
}

func (db *DB) LocalProxyBindings(ctx context.Context) (map[int64]LocalProxyBinding, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT b.account_id,b.proxy_id,b.manual FROM account_local_proxy_bindings b JOIN accounts a ON a.id=b.account_id WHERE a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]LocalProxyBinding)
	for rows.Next() {
		var b LocalProxyBinding
		if err := rows.Scan(&b.AccountID, &b.ProxyID, &b.Manual); err != nil {
			return nil, err
		}
		out[b.AccountID] = b
	}
	return out, rows.Err()
}

func (db *DB) SetAccountLocalProxy(ctx context.Context, accountID, proxyID int64) error {
	if proxyID == 0 {
		_, err := db.conn.ExecContext(ctx, `DELETE FROM account_local_proxy_bindings WHERE account_id=$1`, accountID)
		return err
	}
	result, err := db.conn.ExecContext(ctx, `INSERT INTO account_local_proxy_bindings(account_id,proxy_id,manual) SELECT a.id,p.id,true FROM accounts a,proxies p WHERE a.id=$1 AND p.id=$2 AND p.pool_type='local' AND a.status<>'deleted' ON CONFLICT(account_id) DO UPDATE SET proxy_id=excluded.proxy_id,manual=true`, accountID, proxyID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

// ReconcileLocalProxyBindings runs on configuration/account changes, never on
// inference. Healthy pins survive pool additions and process restarts.
func (db *DB) ReconcileLocalProxyBindings(ctx context.Context) error {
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
		rows, err := tx.QueryContext(ctx, `SELECT id FROM proxies WHERE pool_type='local' AND enabled=true AND COALESCE(test_status,'untested')<>'error' ORDER BY id`)
		if err != nil {
			return err
		}
		var healthy []int64
		for rows.Next() {
			var id int64
			if err = rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			healthy = append(healthy, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if len(healthy) == 0 {
			return tx.Commit()
		}
		loads := make(map[int64]int, len(healthy))
		for _, id := range healthy {
			loads[id] = 0
		}
		rows, err = tx.QueryContext(ctx, `SELECT a.id,COALESCE(b.proxy_id,0),COALESCE(b.manual,false) FROM accounts a LEFT JOIN account_local_proxy_bindings b ON b.account_id=a.id WHERE a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted' ORDER BY a.id`)
		if err != nil {
			return err
		}
		var pending []int64
		for rows.Next() {
			var id, pin int64
			var manual bool
			if err = rows.Scan(&id, &pin, &manual); err != nil {
				rows.Close()
				return err
			}
			if _, ok := loads[pin]; ok {
				loads[pin]++
			} else {
				pending = append(pending, id)
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		sort.Slice(pending, func(i, j int) bool { return pending[i] < pending[j] })
		for _, id := range pending {
			selected := healthy[0]
			for _, candidate := range healthy[1:] {
				if loads[candidate] < loads[selected] {
					selected = candidate
				}
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO account_local_proxy_bindings(account_id,proxy_id,manual) VALUES($1,$2,false) ON CONFLICT(account_id) DO UPDATE SET proxy_id=excluded.proxy_id,manual=false`, id, selected); err != nil {
				return err
			}
			loads[selected]++
		}
		return tx.Commit()
	})
}
