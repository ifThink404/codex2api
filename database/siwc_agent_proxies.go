package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
)

// Proxy bindings are routing metadata, separate from rotating authorization.
// Listing them never loads or decrypts a credential.
type SIWCAgentProxyBinding struct {
	RegistrationID string
	AccountID      int64
	ProxyID        int64
	LocalProxyID   int64
	ProxyIDs       []int64
	LocalProxyIDs  []int64
}

func (b SIWCAgentProxyBinding) IDsForPool(pool string) []int64 {
	return (SIWCAgentSettings{ProxyID: b.ProxyID, LocalProxyID: b.LocalProxyID, ProxyIDs: b.ProxyIDs, LocalProxyIDs: b.LocalProxyIDs}).ProxyGroup(pool)
}

func (b SIWCAgentProxyBinding) ForPool(pool string) int64 {
	if pool == ProxyPoolLocal {
		return b.LocalProxyID
	}
	return b.ProxyID
}

func (db *DB) ListSIWCAgentProxyBindings(ctx context.Context) ([]SIWCAgentProxyBinding, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT sa.registration_id,sa.account_id,sa.settings FROM siwc_accounts sa JOIN accounts a ON a.id=sa.account_id WHERE a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted' AND a.deleted_at IS NULL ORDER BY sa.registration_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []SIWCAgentProxyBinding
	for rows.Next() {
		var b SIWCAgentProxyBinding
		var raw string
		if err := rows.Scan(&b.RegistrationID, &b.AccountID, &raw); err != nil {
			return nil, err
		}
		var settings SIWCAgentSettings
		if err := json.Unmarshal([]byte(raw), &settings); err != nil {
			return nil, err
		}
		b.ProxyID, b.LocalProxyID = settings.ProxyID, settings.LocalProxyID
		b.ProxyIDs, b.LocalProxyIDs = settings.ProxyIDs, settings.LocalProxyIDs
		result = append(result, b)
	}
	return result, rows.Err()
}

type SIWCAgentProxyChange struct {
	RegistrationID  string
	ExpectedProxyID int64
	ProxyID         int64
}

// Compare only the binding being changed. Model discovery, token refresh and
// editing the other pool cannot overwrite it; a concurrent manual rebind wins.
func (db *DB) SetSIWCAgentProxyBindings(ctx context.Context, pool string, changes []SIWCAgentProxyChange) (parents []int64, changed int, err error) {
	if pool != ProxyPoolNormal && pool != ProxyPoolLocal {
		return nil, 0, fmt.Errorf("invalid proxy pool")
	}
	field := "proxy_id"
	if pool == ProxyPoolLocal {
		field = "local_proxy_id"
	}
	sorted := append([]SIWCAgentProxyChange(nil), changes...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].RegistrationID < sorted[j].RegistrationID })
	err = db.withWriteTx(ctx, func(tx *sql.Tx) error {
		seen := make(map[int64]bool)
		for _, change := range sorted {
			if change.ProxyID <= 0 {
				return fmt.Errorf("invalid proxy id")
			}
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM proxies WHERE id=$1 AND pool_type=$2 AND enabled=TRUE AND COALESCE(test_status,'untested')<>'error'`, change.ProxyID, pool).Scan(&count); err != nil {
				return err
			}
			if count != 1 {
				return fmt.Errorf("候选代理已不可用，请刷新后重试")
			}
			query := `SELECT sa.account_id,sa.settings FROM siwc_accounts sa JOIN accounts a ON a.id=sa.account_id WHERE sa.registration_id=$1 AND a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted' AND a.deleted_at IS NULL`
			if !db.isSQLite() {
				query += ` FOR UPDATE OF sa`
			}
			var parent int64
			var raw string
			if err := tx.QueryRowContext(ctx, query, change.RegistrationID).Scan(&parent, &raw); err != nil {
				if err == sql.ErrNoRows {
					continue
				}
				return err
			}
			var settings SIWCAgentSettings
			if err := json.Unmarshal([]byte(raw), &settings); err != nil {
				return err
			}
			current := settings.ProxyID
			if pool == ProxyPoolLocal {
				current = settings.LocalProxyID
			}
			if current != change.ExpectedProxyID || current == change.ProxyID {
				continue
			}
			var values map[string]any
			if err := json.Unmarshal([]byte(raw), &values); err != nil {
				return err
			}
			values[field] = change.ProxyID
			next, err := json.Marshal(values)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE siwc_accounts SET settings=$1 WHERE registration_id=$2 AND account_id=$3`, string(next), change.RegistrationID, parent); err != nil {
				return err
			}
			changed++
			seen[parent] = true
		}
		for parent := range seen {
			if err := insertSchedulerOutboxEventTx(ctx, tx, SchedulerEntityAccount, parent, "siwc_proxy_changed"); err != nil {
				return err
			}
			parents = append(parents, parent)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	sort.Slice(parents, func(i, j int) bool { return parents[i] < parents[j] })
	return parents, changed, nil
}

func (db *DB) CountSIWCAgentsByProxy(ctx context.Context, pool string) (map[int64]int64, error) {
	return db.countSIWCAgentsByProxy(ctx, pool, db.conn.QueryContext)
}

func (db *DB) countSIWCAgentsByProxy(ctx context.Context, pool string, query func(context.Context, string, ...any) (*sql.Rows, error)) (map[int64]int64, error) {
	field := "proxy_id"
	groupField := "proxy_ids"
	if pool == ProxyPoolLocal {
		field = "local_proxy_id"
		groupField = "local_proxy_ids"
	}
	expr := "COALESCE((sa.settings::jsonb->>'" + field + "')::bigint,0)"
	join := " CROSS JOIN LATERAL jsonb_array_elements_text(CASE WHEN " + expr + ">0 THEN jsonb_build_array(" + expr + ") ELSE COALESCE(NULLIF(sa.settings::jsonb->'" + groupField + "','null'::jsonb),'[]'::jsonb) END) node(value)"
	value := "node.value::bigint"
	if db.isSQLite() {
		expr = "COALESCE(CAST(json_extract(sa.settings,'$." + field + "') AS INTEGER),0)"
		join = " JOIN json_each(CASE WHEN " + expr + ">0 THEN json_array(" + expr + ") ELSE COALESCE(json_extract(sa.settings,'$." + groupField + "'),'[]') END) node"
		value = "CAST(node.value AS INTEGER)"
	}
	rows, err := query(ctx, `SELECT `+value+`,COUNT(*) FROM siwc_accounts sa JOIN accounts a ON a.id=sa.account_id`+join+` WHERE a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted' AND a.deleted_at IS NULL GROUP BY `+value)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[int64]int64{}
	for rows.Next() {
		var id, count int64
		if err := rows.Scan(&id, &count); err != nil {
			return nil, err
		}
		if id > 0 {
			counts[id] = count
		}
	}
	return counts, rows.Err()
}
