package database

import (
	"container/heap"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

const DefaultSIWCProxyExits = 5
const MaxSIWCProxyExits = 64

type SIWCProxyPoolSettings struct {
	Enabled       bool `json:"enabled"`
	ExitsPerAgent int  `json:"exits_per_agent"`
}

func (db *DB) GetSIWCProxyPoolSettings(ctx context.Context, pool string) (SIWCProxyPoolSettings, error) {
	settings := SIWCProxyPoolSettings{ExitsPerAgent: DefaultSIWCProxyExits}
	err := db.conn.QueryRowContext(ctx, `SELECT COALESCE(enabled,false),exits_per_agent FROM siwc_proxy_pool_settings WHERE pool_type=$1`, pool).Scan(&settings.Enabled, &settings.ExitsPerAgent)
	if errors.Is(err, sql.ErrNoRows) {
		return settings, nil
	}
	return settings, err
}

func (db *DB) SIWCProxyExitCount(ctx context.Context, pool string) (int, error) {
	settings, err := db.GetSIWCProxyPoolSettings(ctx, pool)
	return settings.ExitsPerAgent, err
}

func (db *DB) SetSIWCProxyExitCount(ctx context.Context, pool string, count int) error {
	_, err := db.UpdateSIWCProxyPoolSettings(ctx, pool, nil, &count)
	return err
}

func (db *DB) lockSIWCProxyAllocator(ctx context.Context, tx *sql.Tx) error {
	if db.isSQLite() {
		return nil // withWriteTx already holds the SQLite writer gate.
	}
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(187541,10019)`)
	return err
}

func (db *DB) UpdateSIWCProxyPoolSettings(ctx context.Context, pool string, enabled *bool, count *int) (SIWCProxyPoolSettings, error) {
	var saved SIWCProxyPoolSettings
	if (pool != ProxyPoolNormal && pool != ProxyPoolLocal) || (enabled == nil && count == nil) || count != nil && (*count < 1 || *count > MaxSIWCProxyExits) {
		return saved, errors.New("子代理池设置无效")
	}
	err := db.withWriteTx(ctx, func(tx *sql.Tx) error {
		if err := db.lockSIWCProxyAllocator(ctx, tx); err != nil {
			return err
		}
		// The switch and count can be edited independently by different admins.
		if err := tx.QueryRowContext(ctx, `UPDATE siwc_proxy_pool_settings SET enabled=COALESCE($1,enabled),exits_per_agent=COALESCE($2,exits_per_agent)
			WHERE pool_type=$3 RETURNING enabled,exits_per_agent`, enabled, count, pool).Scan(&saved.Enabled, &saved.ExitsPerAgent); err != nil {
			return err
		}
		id := int64(1)
		if pool == ProxyPoolLocal {
			id = 2
		}
		return insertSchedulerOutboxEventTx(ctx, tx, SchedulerEntitySIWCProxyPool, id, pool)
	})
	return saved, err
}

func (s SIWCAgentSettings) ProxyGroup(pool string) []int64 {
	if pool == ProxyPoolLocal {
		if s.LocalProxyID > 0 {
			return []int64{s.LocalProxyID}
		}
		return s.LocalProxyIDs
	}
	if s.ProxyID > 0 {
		return []int64{s.ProxyID}
	}
	return s.ProxyIDs
}

type SIWCProxyGroupOptions struct {
	Pool      string
	AccountID int64 // zero reconciles all parents
}

type SIWCProxyGroupUpdate struct {
	RegistrationID string
	AccountID      int64
	IDs            []int64
}

type siwcProxyGroupRow struct {
	id         string
	parent     int64
	raw        string
	settings   SIWCAgentSettings
	ids        []int64
	changeable bool
}

type siwcProxyLoad struct {
	id    int64
	count int
}
type siwcProxyHeap []siwcProxyLoad

func (h siwcProxyHeap) Len() int { return len(h) }
func (h siwcProxyHeap) Less(i, j int) bool {
	return h[i].count < h[j].count || h[i].count == h[j].count && h[i].id < h[j].id
}
func (h siwcProxyHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *siwcProxyHeap) Push(x any)   { *h = append(*h, x.(siwcProxyLoad)) }
func (h *siwcProxyHeap) Pop() any     { old := *h; x := old[len(old)-1]; *h = old[:len(old)-1]; return x }

// Configuration-time work only. Preserve healthy assignments and fill missing
// slots using a min-heap: O(bindings + new slots * log(proxies)), not a scan of
// the entire proxy pool for every slot. Never read or decrypt credentials.
func (db *DB) ReconcileSIWCProxyGroups(ctx context.Context, opt SIWCProxyGroupOptions) (updates []SIWCProxyGroupUpdate, err error) {
	if opt.Pool != ProxyPoolNormal && opt.Pool != ProxyPoolLocal {
		return nil, errors.New("invalid proxy pool")
	}
	err = db.withWriteTx(ctx, func(tx *sql.Tx) error {
		if err := db.lockSIWCProxyAllocator(ctx, tx); err != nil {
			return err
		}
		// Read after taking the allocator lock so an older reconciliation
		// cannot restore a count superseded by a concurrent settings save.
		var enabled bool
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(enabled,false),exits_per_agent FROM siwc_proxy_pool_settings WHERE pool_type=$1`, opt.Pool).Scan(&enabled, &count); err != nil {
			return err
		}
		if !enabled {
			return nil
		}
		count = min(MaxSIWCProxyExits, max(1, count))
		candidates, err := db.siwcEligibleProxyIDs(ctx, tx, opt.Pool, false)
		if err != nil {
			return err
		}
		eligible := make(map[int64]bool)
		for _, id := range candidates {
			eligible[id] = true
		}
		count = min(count, len(candidates))
		rows, err := tx.QueryContext(ctx, `SELECT sa.registration_id,sa.account_id,sa.settings FROM siwc_accounts sa JOIN accounts a ON a.id=sa.account_id WHERE a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted' AND a.deleted_at IS NULL ORDER BY sa.registration_id`)
		if err != nil {
			return err
		}
		var agents []siwcProxyGroupRow
		loads := make(map[int64]int)
		for rows.Next() {
			var a siwcProxyGroupRow
			if err = rows.Scan(&a.id, &a.parent, &a.raw); err != nil {
				rows.Close()
				return err
			}
			if err = json.Unmarshal([]byte(a.raw), &a.settings); err != nil {
				rows.Close()
				return err
			}
			manual := a.settings.ProxyID
			if opt.Pool == ProxyPoolLocal {
				manual = a.settings.LocalProxyID
			}
			old := a.settings.ProxyGroup(opt.Pool)
			a.changeable = (opt.AccountID == 0 || opt.AccountID == a.parent) && manual == 0
			if !a.changeable {
				a.ids = old
			} else {
				for _, id := range old {
					if eligible[id] && len(a.ids) < count && !slices.Contains(a.ids, id) {
						a.ids = append(a.ids, id)
					}
				}
			}
			for _, id := range a.ids {
				loads[id]++
			}
			agents = append(agents, a)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		h := make(siwcProxyHeap, 0, len(candidates))
		for _, id := range candidates {
			h = append(h, siwcProxyLoad{id, loads[id]})
		}
		heap.Init(&h)
		field := "proxy_ids"
		if opt.Pool == ProxyPoolLocal {
			field = "local_proxy_ids"
		}
		type change struct {
			a    *siwcProxyGroupRow
			next string
		}
		var changes []change
		for i := range agents {
			a := &agents[i]
			if !a.changeable {
				continue
			}
			var held []siwcProxyLoad
			for len(a.ids) < count && h.Len() > 0 {
				node := heap.Pop(&h).(siwcProxyLoad)
				held = append(held, node)
				if slices.Contains(a.ids, node.id) {
					continue
				}
				a.ids = append(a.ids, node.id)
				held[len(held)-1].count++
			}
			for _, node := range held {
				heap.Push(&h, node)
			}
			old := a.settings.ProxyGroup(opt.Pool)
			if slices.Equal(old, a.ids) {
				continue
			}
			fields := make(map[string]json.RawMessage)
			if err = json.Unmarshal([]byte(a.raw), &fields); err != nil {
				return err
			}
			ids := a.ids
			if ids == nil {
				ids = []int64{}
			}
			fields[field], err = json.Marshal(ids)
			if err != nil {
				return err
			}
			next, err := json.Marshal(fields)
			if err != nil {
				return err
			}
			if string(next) != a.raw {
				changes = append(changes, change{a, string(next)})
			}
		}
		parents := make(map[int64]bool)
		// CAS the complete settings object to protect concurrent manual edits.
		// Batch writes keep large imports/settings changes off the per-node SQL path.
		for start := 0; start < len(changes); start += 128 {
			batch := changes[start:min(start+128, len(changes))]
			var q strings.Builder
			q.WriteString(`UPDATE siwc_accounts SET settings=CASE registration_id `)
			args := make([]any, 0, len(batch)*3)
			for i, c := range batch {
				fmt.Fprintf(&q, "WHEN $%d THEN $%d ", i*3+1, i*3+2)
				args = append(args, c.a.id, c.next, c.a.raw)
			}
			q.WriteString("END WHERE ")
			for i := range batch {
				if i > 0 {
					q.WriteString(" OR ")
				}
				fmt.Fprintf(&q, "(registration_id=$%d AND settings=$%d)", i*3+1, i*3+3)
			}
			q.WriteString(" RETURNING registration_id,account_id")
			changed, err := tx.QueryContext(ctx, q.String(), args...)
			if err != nil {
				return err
			}
			saved := make(map[string]bool)
			for changed.Next() {
				var id string
				var parent int64
				if err = changed.Scan(&id, &parent); err != nil {
					changed.Close()
					return err
				}
				saved[id] = true
				parents[parent] = true
			}
			err = changed.Err()
			changed.Close()
			if err != nil {
				return err
			}
			for _, c := range batch {
				if saved[c.a.id] {
					updates = append(updates, SIWCProxyGroupUpdate{c.a.id, c.a.parent, c.a.ids})
				}
			}
		}
		parentIDs := make([]int64, 0, len(parents))
		for id := range parents {
			parentIDs = append(parentIDs, id)
		}
		sort.Slice(parentIDs, func(i, j int) bool { return parentIDs[i] < parentIDs[j] })
		for _, id := range parentIDs {
			if err := insertSchedulerOutboxEventTx(ctx, tx, SchedulerEntityAccount, id, "siwc_proxy_changed"); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updates, nil
}
