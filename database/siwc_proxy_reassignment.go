package database

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
)

var (
	ErrSIWCProxyPoolDisabled = errors.New("该子代理池已关闭，当前跟随父账号")
	ErrSIWCProxyFixed        = errors.New("该子授权已固定出口，请先切换为自动分配")
	ErrSIWCProxyUnavailable  = errors.New("该子代理池暂无可分配的出口")
	ErrSIWCExpectedProxyIDs  = errors.New("当前自动分组须为最多 64 个不重复的正整数出口 ID")
)

type SIWCProxyReassignment struct {
	AccountID      int64   `json:"account_id"`
	RegistrationID string  `json:"registration_id"`
	Pool           string  `json:"pool_type"`
	IDs            []int64 `json:"proxy_ids"`
	Changed        bool    `json:"changed"`
	Stale          bool    `json:"stale,omitempty"`
}

func (db *DB) siwcEligibleProxyIDs(ctx context.Context, tx *sql.Tx, pool string, lockRows bool) ([]int64, error) {
	q := `SELECT id FROM proxies WHERE pool_type=$1 AND enabled=TRUE AND COALESCE(test_status,'untested')<>'error' ORDER BY id`
	if lockRows && !db.isSQLite() {
		q += " FOR SHARE"
	}
	rows, err := tx.QueryContext(ctx, q, pool)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Rank fresh exits first. Within each class, the group with fewer attached
// grants wins; proxy ID breaks ties exactly as in ordinary automatic allocation.
func reassignedSIWCProxyIDs(candidates, previous []int64, loads map[int64]int64, target int) []int64 {
	held := make(map[int64]bool, len(previous))
	for _, id := range previous {
		held[id] = true
	}
	slices.SortFunc(candidates, func(a, b int64) int {
		if held[a] != held[b] {
			if held[a] {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(loads[a], loads[b]), cmp.Compare(a, b))
	})
	selected := candidates[:min(len(candidates), target)]
	if len(previous) == len(held) && len(selected) == len(previous) && len(selected) > 0 && held[selected[0]] {
		return previous // Identical membership: retain the existing rotation order.
	}
	return selected
}

func (db *DB) ReassignSIWCProxyGroup(ctx context.Context, parent int64, id, pool string, expected []int64) (SIWCProxyReassignment, error) {
	result := SIWCProxyReassignment{AccountID: parent, RegistrationID: id, Pool: pool}
	if pool != ProxyPoolNormal && pool != ProxyPoolLocal {
		return result, errors.New("invalid proxy pool")
	}
	if len(expected) > MaxSIWCProxyExits {
		return result, ErrSIWCExpectedProxyIDs
	}
	for i, exit := range expected {
		if exit <= 0 || slices.Contains(expected[:i], exit) {
			return result, ErrSIWCExpectedProxyIDs
		}
	}
	err := db.withWriteTx(ctx, func(tx *sql.Tx) error {
		if err := db.lockSIWCProxyAllocator(ctx, tx); err != nil {
			return err
		}
		q := `SELECT sa.settings FROM siwc_accounts sa JOIN accounts a ON a.id=sa.account_id
			WHERE sa.registration_id=$1 AND sa.account_id=$2 AND a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted' AND a.deleted_at IS NULL`
		if !db.isSQLite() {
			q += " FOR UPDATE OF sa"
		}
		var raw string
		if err := tx.QueryRowContext(ctx, q, id, parent).Scan(&raw); err != nil {
			return err
		}
		var settings SIWCAgentSettings
		if err := json.Unmarshal([]byte(raw), &settings); err != nil {
			return err
		}
		var poolSettings SIWCProxyPoolSettings
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(enabled,false),exits_per_agent FROM siwc_proxy_pool_settings WHERE pool_type=$1`, pool).Scan(&poolSettings.Enabled, &poolSettings.ExitsPerAgent); err != nil {
			return err
		}
		if !poolSettings.Enabled {
			return ErrSIWCProxyPoolDisabled
		}
		field, fixed := "proxy_ids", settings.ProxyID
		if pool == ProxyPoolLocal {
			field, fixed = "local_proxy_ids", settings.LocalProxyID
		}
		if fixed != 0 {
			return ErrSIWCProxyFixed
		}
		previous := settings.ProxyGroup(pool)
		if expected != nil && !slices.Equal(expected, previous) {
			result.Stale = true
			result.IDs = append([]int64{}, previous...)
			return nil
		}
		candidates, err := db.siwcEligibleProxyIDs(ctx, tx, pool, true)
		if err != nil {
			return err
		}
		if len(candidates) == 0 {
			return ErrSIWCProxyUnavailable
		}
		loads, err := db.countSIWCAgentsByProxy(ctx, pool, tx.QueryContext)
		if err != nil {
			return err
		}
		result.IDs = reassignedSIWCProxyIDs(candidates, previous, loads, min(MaxSIWCProxyExits, max(1, poolSettings.ExitsPerAgent)))
		result.Changed = !slices.Equal(previous, result.IDs)
		if !result.Changed {
			return nil
		}
		// Preserve unknown settings and the other pool. The target row remains
		// locked through the settings update and scheduler outbox publication.
		fields := make(map[string]json.RawMessage)
		if err := json.Unmarshal([]byte(raw), &fields); err != nil {
			return err
		}
		fields[field], err = json.Marshal(result.IDs)
		if err != nil {
			return err
		}
		next, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE siwc_accounts SET settings=$1 WHERE registration_id=$2 AND account_id=$3`, string(next), id, parent); err != nil {
			return err
		}
		return insertSchedulerOutboxEventTx(ctx, tx, SchedulerEntityAccount, parent, "siwc_proxy_changed")
	})
	if err != nil {
		return SIWCProxyReassignment{}, err
	}
	return result, nil
}
