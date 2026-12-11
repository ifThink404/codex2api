package auth

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
)

type siwcProxyPoolSnapshot struct {
	database.SIWCProxyPoolSettings
	nodes       map[int64]LocalProxyRoute
	eligible    int
	groupsReady bool
}

func (s *Store) siwcChildPool(pool string) *atomic.Pointer[siwcProxyPoolSnapshot] {
	if pool == database.ProxyPoolLocal {
		return &s.siwcLocalProxyPool
	}
	return &s.siwcProxyPool
}

func (s *Store) SIWCChildProxyPoolEnabled(pool string) bool {
	if s == nil {
		return false
	}
	v := s.siwcChildPool(pool).Load()
	return v != nil && v.Enabled
}

// Update only the chosen child's group. Existing leases retain their exits.
func (s *Store) ReassignSIWCAgentProxies(ctx context.Context, id, pool string, expected []int64) (database.SIWCProxyReassignment, error) {
	var empty database.SIWCProxyReassignment
	parent, err := s.db.SIWCAccountID(ctx, id)
	if err != nil {
		return empty, err
	}
	account := s.FindByID(parent)
	if account == nil {
		return empty, sql.ErrNoRows
	}
	// Use the pool publisher's lock order so a previous reconciliation
	// cannot publish stale groups after this administrative update.
	lock := &s.proxyPoolReloadMu
	if pool == database.ProxyPoolLocal {
		lock = &s.localProxyReloadMu
	}
	lock.Lock()
	defer lock.Unlock()
	account.siwcAdminMu.Lock()
	defer account.siwcAdminMu.Unlock()
	p := account.siwcPool()
	if p == nil {
		return empty, sql.ErrNoRows
	}
	p.mu.Lock()
	var target *siwcAgent
	for _, agent := range p.agents {
		if agent.id == id {
			target = agent
			break
		}
	}
	p.mu.Unlock()
	if target == nil {
		return empty, sql.ErrNoRows
	}
	saved, err := s.db.ReassignSIWCProxyGroup(ctx, parent, id, pool, expected)
	if err != nil {
		return empty, err
	}
	p.mu.Lock()
	setSIWCProxyGroup(&target.settings, pool, slices.Clone(saved.IDs))
	p.mu.Unlock()
	return saved, nil
}

// A child-only settings change must not run parent assignment or balance the
// other pool. Serialize it with inventory reloads for this same pool.
func (s *Store) ReloadSIWCProxyPoolSettings(ctx context.Context, pool string) error {
	if pool != database.ProxyPoolNormal && pool != database.ProxyPoolLocal {
		return fmt.Errorf("invalid proxy pool %q", pool)
	}
	lock := &s.proxyPoolReloadMu
	if pool == database.ProxyPoolLocal {
		lock = &s.localProxyReloadMu
	}
	lock.Lock()
	defer lock.Unlock()
	rows, err := s.db.ListProxiesForPool(ctx, pool)
	if err != nil {
		return err
	}
	return s.publishSIWCProxyPool(ctx, pool, rows)
}

// Called with the corresponding pool reload lock. The parent pool can be
// disabled while these nodes still serve child grants.
func (s *Store) publishSIWCProxyPool(ctx context.Context, pool string, rows []*database.ProxyRow) error {
	var settings database.SIWCProxyPoolSettings
	if s.db != nil {
		var err error
		settings, err = s.db.GetSIWCProxyPoolSettings(ctx, pool)
		if err != nil {
			return err
		}
	}
	snapshot := &siwcProxyPoolSnapshot{SIWCProxyPoolSettings: settings, nodes: make(map[int64]LocalProxyRoute, len(rows))}
	reason := "agent_proxy"
	if pool == database.ProxyPoolLocal {
		reason = "agent_local_proxy"
	}
	for _, row := range rows {
		if row == nil {
			continue
		}
		node := LocalProxyRoute{health: s.proxyProbes.node(pool, row.URL), Enabled: true, ProxyID: row.ID, Label: row.Label, Usable: row.Enabled && row.TestStatus != "error", Reason: reason}
		if node.Usable {
			snapshot.eligible++
			node.URL = row.URL
		}
		snapshot.nodes[row.ID] = node
	}
	slot := s.siwcChildPool(pool)
	previous := slot.Swap(snapshot)
	if snapshot.Enabled && (previous == nil || !previous.Enabled || !previous.groupsReady || previous.ExitsPerAgent != snapshot.ExitsPerAgent || !sameSIWCProxyCandidates(previous.nodes, snapshot.nodes)) {
		if err := s.reconcileSIWCProxyGroups(ctx, pool, 0, nil); err != nil {
			return err
		}
	}
	ready := *snapshot
	ready.groupsReady = true
	slot.Store(&ready)
	return nil
}

func sameSIWCProxyCandidates(a, b map[int64]LocalProxyRoute) bool {
	for id, node := range a {
		if node.Usable {
			if next, ok := b[id]; !ok || !next.Usable {
				return false
			}
		}
	}
	for id, node := range b {
		if node.Usable {
			if previous, ok := a[id]; !ok || !previous.Usable {
				return false
			}
		}
	}
	return true
}

// Used only while loading accounts or changing proxy configuration. Updates
// the routing metadata in place without copying/decrypting model histories or
// replacing active child objects and their occupancy counters.
func (s *Store) reconcileSIWCProxyGroups(ctx context.Context, pool string, accountID int64, records []database.SIWCAgentRecord) error {
	if s == nil || s.db == nil {
		return nil
	}
	updates, err := s.db.ReconcileSIWCProxyGroups(ctx, database.SIWCProxyGroupOptions{Pool: pool, AccountID: accountID})
	if err != nil {
		return err
	}
	byParent := make(map[int64]map[string][]int64)
	byID := make(map[string][]int64, len(updates))
	for _, u := range updates {
		if byParent[u.AccountID] == nil {
			byParent[u.AccountID] = make(map[string][]int64)
		}
		byParent[u.AccountID][u.RegistrationID] = u.IDs
		byID[u.RegistrationID] = u.IDs
	}
	for i := range records {
		if ids, ok := byID[records[i].Record.ID]; ok {
			setSIWCProxyGroup(&records[i].Settings, pool, ids)
		}
	}
	for parent, changed := range byParent {
		// Account loading merges these records while holding its admin lock.
		// Pool-wide publishing must serialize with that merge to avoid an older
		// DB read replacing the newly assigned groups.
		if parent == accountID && records != nil {
			continue
		}
		if a := s.FindByID(parent); a != nil {
			a.siwcAdminMu.Lock()
			if p := a.siwcPool(); p != nil {
				p.mu.Lock()
				for _, child := range p.agents {
					if ids, ok := changed[child.id]; ok {
						setSIWCProxyGroup(&child.settings, pool, ids)
					}
				}
				p.mu.Unlock()
			}
			a.siwcAdminMu.Unlock()
		}
	}
	return nil
}

func setSIWCProxyGroup(settings *database.SIWCAgentSettings, pool string, ids []int64) {
	if pool == database.ProxyPoolLocal {
		settings.LocalProxyIDs = ids
	} else {
		settings.ProxyIDs = ids
	}
}

func (s *Store) prepareSIWCProxyGroups(ctx context.Context, accountID int64, records []database.SIWCAgentRecord) error {
	for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
		snapshot := s.siwcChildPool(pool).Load()
		if snapshot == nil || !snapshot.Enabled {
			continue
		}
		desired := min(snapshot.ExitsPerAgent, snapshot.eligible)
		needs := false
		for _, r := range records {
			manual := r.Settings.ProxyID
			if pool == database.ProxyPoolLocal {
				manual = r.Settings.LocalProxyID
			}
			if manual > 0 {
				continue
			}
			ids := r.Settings.ProxyGroup(pool)
			if len(ids) != desired {
				needs = true
				break
			}
			for _, id := range ids {
				if node, ok := snapshot.nodes[id]; !ok || !node.Usable {
					needs = true
					break
				}
			}
		}
		if needs {
			if err := s.reconcileSIWCProxyGroups(ctx, pool, accountID, records); err != nil {
				return err
			}
		}
	}
	return nil
}

// The caller already holds the child admission lock. Pin first, then choose
// least occupied for a new session. Work is bounded by that child's exit group
// (default five), never the full proxy inventory. No new session cache is needed.
func (s *Store) selectSIWCProxyExitsLocked(lease *SIWCAgentLease, keys []string, now time.Time) {
	child := lease.agent
	var pinnedNormal, pinnedLocal int64
	for _, key := range keys {
		if b := lease.pool.bindings[key]; key != "" && b.id == child.id && (b.active > 0 || now.Before(b.until)) {
			pinnedNormal = cmp.Or(pinnedNormal, b.proxyID)
			pinnedLocal = cmp.Or(pinnedLocal, b.localProxyID)
			if pinnedNormal != 0 && pinnedLocal != 0 {
				break
			}
		}
	}
	if lease.routeOrder.line(lease.routeIndex) != nil {
		// The ordered policy bypasses both child pools. Keep pre-existing
		// session pins for when the administrator restores legacy routing.
		lease.affinityProxyID, lease.affinityLocalProxyID = pinnedNormal, pinnedLocal
		return
	}
	normalID := s.siwcProxyPool.Load().selectExit(child.settings.ProxyID, child.settings.ProxyIDs, pinnedNormal, child.normalProxyInflight, child.proxyCursor)
	localID := s.siwcLocalProxyPool.Load().selectExit(child.settings.LocalProxyID, child.settings.LocalProxyIDs, pinnedLocal, child.localProxyInflight, child.proxyCursor)
	lease.proxyID, lease.localProxyID = normalID, localID
	// Parent-routed turns reserve no child exit. Keep the last session pin
	// across their response IDs so it can be reused if still healthy on re-enable.
	lease.affinityProxyID = cmp.Or(normalID, pinnedNormal)
	lease.affinityLocalProxyID = cmp.Or(localID, pinnedLocal)
	if normalID > 0 {
		if child.normalProxyInflight == nil {
			child.normalProxyInflight = make(map[int64]int)
		}
		child.normalProxyInflight[normalID]++
	}
	if localID > 0 {
		if child.localProxyInflight == nil {
			child.localProxyInflight = make(map[int64]int)
		}
		child.localProxyInflight[localID]++
	}
	child.proxyCursor++
}

func (p *siwcProxyPoolSnapshot) selectExit(manual int64, group []int64, pinned int64, occupied map[int64]int, cursor uint64) int64 {
	if p == nil || !p.Enabled {
		return 0 // Inherit the parent, including for previously pinned sessions.
	}
	if manual > 0 {
		return manual
	}
	return selectSIWCProxyExit(group, pinned, p.nodes, occupied, cursor)
}

func (p *siwcProxyPoolSnapshot) route(id int64) LocalProxyRoute {
	if p != nil {
		if route, ok := p.nodes[id]; ok {
			return route
		}
	}
	return LocalProxyRoute{Enabled: true, ProxyID: id, Reason: "proxy_missing"}
}

func selectSIWCProxyExit(ids []int64, pinned int64, nodes map[int64]LocalProxyRoute, occupied map[int64]int, cursor uint64) int64 {
	// Healthy old sessions survive group-size changes; failed exits recover on
	// the next request. Existing in-flight leases retain their original route.
	if pinned > 0 {
		if node, ok := nodes[pinned]; ok && node.available() {
			return pinned
		}
	}
	selected := int64(0)
	for i := 0; i < len(ids); i++ {
		id := ids[(int(cursor%uint64(len(ids)))+i)%len(ids)]
		if node, ok := nodes[id]; !ok || !node.available() {
			continue
		}
		if selected == 0 || occupied[id] < occupied[selected] {
			selected = id
		}
	}
	if selected == 0 {
		// Preserve an unavailable binding for the existing neutral error boundary
		// instead of interpreting it as permission to switch to parent/direct.
		if pinned > 0 {
			return pinned
		}
		if len(ids) > 0 {
			return ids[0]
		}
	}
	return selected
}

func (l *SIWCAgentLease) bindProxyExitsLocked(key string) {
	if key == "" {
		return
	}
	b := l.pool.bindings[key]
	if b.id == l.agent.id {
		b.proxyID, b.localProxyID = l.affinityProxyID, l.affinityLocalProxyID
		l.pool.bindings[key] = b
	}
}

func releaseSIWCProxyExit(counts map[int64]int, id int64) {
	if counts[id] <= 1 {
		delete(counts, id)
	} else {
		counts[id]--
	}
}
