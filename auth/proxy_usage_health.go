package auth

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
)

const (
	proxyUsageQueueLimit = 8192
	proxyUsageBatchSize  = 128
	proxyUsageFlushDelay = 250 * time.Millisecond
	proxyUsageRetryDelay = 30 * time.Second
	proxyUsagePending    = 1
	proxyUsageConfirmed  = 2
	proxyUsageStale      = 3
)

type proxyUsageNode struct {
	identity database.ProxyUsageSuccess
	state    atomic.Uint32
	retryAt  atomic.Int64
}

type proxyUsageInventory map[string]*proxyUsageNode

// Only first successes enter the queue. Known healthy nodes take a map lookup
// and atomic read, with no SQL, JSON parsing or extra network requests.
type proxyUsageHealth struct {
	normal  atomic.Pointer[proxyUsageInventory]
	local   atomic.Pointer[proxyUsageInventory]
	mu      sync.Mutex
	pending []*proxyUsageNode
	running bool
	write   func(context.Context, []database.ProxyUsageSuccess) (map[int64]bool, error)
	start   func(func(context.Context)) bool
}

func (h *proxyUsageHealth) inventory(pool string) *atomic.Pointer[proxyUsageInventory] {
	if pool == database.ProxyPoolLocal {
		return &h.local
	}
	return &h.normal
}

// Called under the corresponding pool's reload lock. Keep in-flight and
// confirmed entries when a concurrent inventory read still says untested.
func (h *proxyUsageHealth) publish(pool string, rows []*database.ProxyRow) {
	if h == nil {
		return
	}
	index := h.inventory(pool)
	previous := index.Load()
	next := make(proxyUsageInventory)
	for _, row := range rows {
		if row == nil || !row.Enabled || row.TestStatus != database.ProxyTestStatusUntested || row.URL == "" {
			continue
		}
		identity := database.ProxyUsageSuccess{ID: row.ID, URL: row.URL, Pool: pool}
		var node *proxyUsageNode
		if previous != nil {
			node = (*previous)[row.URL]
		}
		if node == nil || node.identity != identity || node.state.Load() == proxyUsageStale {
			node = &proxyUsageNode{identity: identity}
		}
		next[row.URL] = node
	}
	index.Store(&next)
}

func (h *proxyUsageHealth) observe(pool, url string) {
	if h == nil || url == "" {
		return
	}
	index := h.inventory(pool).Load()
	if index == nil {
		return
	}
	node := (*index)[url]
	if node == nil || node.state.Load() != 0 {
		return
	}
	if retryAt := node.retryAt.Load(); retryAt != 0 && time.Now().UnixNano() < retryAt {
		return
	}
	if !node.state.CompareAndSwap(0, proxyUsagePending) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.pending) >= proxyUsageQueueLimit {
		node.retryAt.Store(time.Now().Add(proxyUsageRetryDelay).UnixNano())
		node.state.Store(0)
		return
	}
	h.pending = append(h.pending, node)
	if !h.running {
		h.running = true
		if !h.start(h.flush) {
			h.resetPending()
		}
	}
}

// The worker exits when drained; the DB's existing lifecycle tracks the one
// bounded writer and drains it before closing SQL. No permanent polling loop.
func (h *proxyUsageHealth) flush(ctx context.Context) {
	timer := time.NewTimer(proxyUsageFlushDelay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
	for {
		h.mu.Lock()
		if ctx.Err() != nil || len(h.pending) == 0 {
			h.resetPending()
			h.mu.Unlock()
			return
		}
		n := min(len(h.pending), proxyUsageBatchSize)
		batch := h.pending[:n:n]
		h.pending = h.pending[n:]
		h.mu.Unlock()
		used := make([]database.ProxyUsageSuccess, len(batch))
		for i, node := range batch {
			used[i] = node.identity
		}
		writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		confirmed, err := h.write(writeCtx, used)
		cancel()
		for _, node := range batch {
			if confirmed[node.identity.ID] {
				node.state.Store(proxyUsageConfirmed)
			} else if err == nil {
				// A manual edit/failure wins. Await a fresh inventory before
				// accepting another success for this stale snapshot.
				node.state.Store(proxyUsageStale)
			} else {
				node.retryAt.Store(time.Now().Add(proxyUsageRetryDelay).UnixNano())
				node.state.Store(0)
			}
		}
	}
}

// Caller holds mu. Rejected work can be retried on a later real success.
func (h *proxyUsageHealth) resetPending() {
	for _, node := range h.pending {
		node.retryAt.Store(time.Now().Add(proxyUsageRetryDelay).UnixNano())
		node.state.Store(0)
	}
	h.pending = nil
	h.running = false
}

// RecordSIWCAgentProxySuccess uses the lease's actual model route, including
// inherited routes. Never confirm the other pool or a configured direct route.
func (s *Store) RecordSIWCAgentProxySuccess(ctx context.Context) {
	if s == nil || s.proxyUsageHealth == nil {
		return
	}
	routes, ok := SIWCAgentProxyRoutesFromContext(ctx)
	if !ok {
		return
	}
	route, pool := routes.Local, database.ProxyPoolLocal
	if routes.ModelUsesNormal {
		route, pool = routes.Normal, database.ProxyPoolNormal
	}
	if route.Usable {
		s.proxyUsageHealth.observe(pool, route.URL)
	}
}
