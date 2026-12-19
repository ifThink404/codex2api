package auth

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
)

type ProxyProbeTarget struct {
	ID        int64
	URL, Pool string
	Force     bool
}

type proxyProbeNode struct {
	statusMu    sync.Mutex // control-plane updates only; never used by selection
	target      ProxyProbeTarget
	queued      atomic.Bool
	retryAt     atomic.Int64
	disabled    atomic.Bool
	completedAt atomic.Int64
}

type proxyProbeIndex map[string]*proxyProbeNode
type proxyProbeCallback struct {
	enqueue     func(ProxyProbeTarget) bool
	concurrency func(int)
}
type proxyProbeTracking struct {
	normal   atomic.Pointer[proxyProbeIndex]
	local    atomic.Pointer[proxyProbeIndex]
	callback atomic.Pointer[proxyProbeCallback]
}

func (h *proxyProbeTracking) index(pool string) *atomic.Pointer[proxyProbeIndex] {
	if pool == database.ProxyPoolLocal {
		return &h.local
	}
	return &h.normal
}
func (h *proxyProbeTracking) node(pool, url string) *proxyProbeNode {
	if h == nil {
		return nil
	}
	index := h.index(pool).Load()
	if index == nil {
		return nil
	}
	return (*index)[strings.TrimSpace(url)]
}
func (h *proxyProbeTracking) publish(pool string, rows []*database.ProxyRow) {
	if h == nil {
		return
	}
	old := h.index(pool).Load()
	next := make(proxyProbeIndex, len(rows))
	for _, row := range rows {
		if row == nil {
			continue
		}
		target := ProxyProbeTarget{ID: row.ID, URL: row.URL, Pool: pool}
		var node *proxyProbeNode
		if old != nil {
			node = (*old)[strings.TrimSpace(row.URL)]
		}
		if node == nil || node.target != target {
			node = &proxyProbeNode{target: target}
		}
		// Do not clear queued on a stale inventory read or a passive success.
		if row.ProbeState != "" && row.ProbeState != "running" || row.TestStatus != database.ProxyTestStatusUntested && row.ProbeState == "" {
			node.queued.Store(true)
		}
		if row.ProbeState == "running" {
			node.retryAt.Store(row.ProbeCheckedAt + 120000)
		}
		node.statusMu.Lock()
		if row.ProbeCheckedAt >= node.completedAt.Load() {
			node.disabled.Store(!row.Enabled || row.TestStatus == database.ProxyTestStatusError)
			if row.ProbeState != "running" {
				node.completedAt.Store(row.ProbeCheckedAt)
			}
		}
		node.statusMu.Unlock()
		next[strings.TrimSpace(row.URL)] = node
	}
	h.index(pool).Store(&next)
}

// Installed once by the admin probe service. The request path only performs
// an indexed lookup and a first-use CAS; no SQL or per-request goroutines.
func (s *Store) SetProxyProbeEnqueuer(enqueue func(ProxyProbeTarget) bool, concurrency ...func(int)) {
	if s != nil && s.proxyProbes != nil {
		callback := &proxyProbeCallback{enqueue: enqueue}
		if len(concurrency) > 0 {
			callback.concurrency = concurrency[0]
		}
		s.proxyProbes.callback.Store(callback)
	}
}
func (h *proxyProbeTracking) observe(pool, url string) {
	if h == nil || url == "" {
		return
	}
	node := h.node(pool, url)
	if node == nil {
		return
	}
	callback := h.callback.Load()
	if callback == nil || node.disabled.Load() {
		return
	}
	target := node.target
	if node.queued.Load() {
		return
	}
	if after := node.retryAt.Load(); after > 0 && time.Now().UnixMilli() < after {
		return
	}
	if !node.queued.CompareAndSwap(false, true) {
		return
	}

	if !callback.enqueue(target) {
		node.retryAt.Store(time.Now().Add(30 * time.Second).UnixMilli())
		node.queued.Store(false)
	}
}

func (s *Store) ObserveProxyUse(pool, url string) {
	if s != nil {
		s.proxyProbes.observe(pool, url)
	}
}
func (s *Store) ObserveSIWCProxyUse(ctx context.Context) {
	if r, ok := SIWCAgentProxyRoutesFromContext(ctx); ok {
		route, pool := r.Local, database.ProxyPoolLocal
		if r.ModelUsesNormal {
			route, pool = r.Normal, database.ProxyPoolNormal
		}
		if route.Usable {
			s.ObserveProxyUse(pool, route.URL)
		}
	}
}
func (s *Store) ProxyProbeFinished(target ProxyProbeTarget, result database.ProxyProbeResult, err error) {
	if s == nil {
		return
	}
	node := s.proxyProbes.node(target.Pool, target.URL)
	if node == nil || node.target.ID != target.ID {
		return
	}
	if err != nil {
		node.retryAt.Store(time.Now().Add(2 * time.Minute).UnixMilli())
		node.queued.Store(false)
		return
	}
	node.queued.Store(true)
	node.statusMu.Lock()
	defer node.statusMu.Unlock()
	if result.CheckedAt < node.completedAt.Load() {
		return
	}
	if result.CheckedAt > 0 {
		node.completedAt.Store(result.CheckedAt)
	}
	if result.Conclusive {
		node.disabled.Store(!result.Success)
	}
}

// Only explicit configuration and completed probe results affect eligibility.
// A transient model connection failure must not delay a recovered supplier.
func (r LocalProxyRoute) available() bool {
	return r.Usable && (r.health == nil || !r.health.disabled.Load())
}

func (s *Store) refreshProxyTestConcurrency(ctx context.Context) error {
	if s.proxyProbes == nil || s.db == nil {
		return nil
	}
	cb := s.proxyProbes.callback.Load()
	if cb == nil || cb.concurrency == nil {
		return nil
	}
	n, err := s.db.ProxyTestConcurrency(ctx)
	if err == nil {
		cb.concurrency(n)
	}
	return err
}

// ModelRequestProxyURL calls this after the effective route has been resolved.
func ObserveAccountProxyUse(a *Account, url string) {
	if a == nil || url == "" {
		return
	}
	if s := a.proxyRouteStore.Load(); s != nil && s.proxyProbes != nil {
		pool := database.ProxyPoolNormal
		if s.proxyProbes.node(pool, url) == nil {
			pool = database.ProxyPoolLocal
		}
		s.ObserveProxyUse(pool, url)
	}
}
