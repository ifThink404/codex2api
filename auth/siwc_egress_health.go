package auth

import (
	"context"
	"crypto/sha256"
	"sync"
	"sync/atomic"
	"time"
)

// Passive model-connection health. No URL, credential, session identifier or
// message is retained. No database work, probes or changes to route assignments.
const (
	siwcEgressLimit        = 512
	siwcEgressCooldown     = 15 * time.Second
	siwcEgressProbeSpacing = 5 * time.Second
)

type siwcEgressHealth struct {
	mu          sync.RWMutex
	nodes       map[[32]byte]*SIWCConnectionHealth
	activeUntil atomic.Int64
}

type siwcConnectionBucket struct {
	tick                                                        int64
	fresh, reused, failed, tlsFailed, tlsSamples, tlsMS, waitMS int64
	connectionErrors                                            int64
}

type SIWCConnectionHealth struct {
	registry                  *siwcEgressHealth
	until, nextProbe, touched atomic.Int64
	mu                        sync.Mutex
	buckets                   [6]siwcConnectionBucket
	last                      time.Time
	failures, recovery        int
}

type SIWCConnectionStats struct {
	Connected            int64 `json:"connected"`
	Reused               int64 `json:"reused"`
	ConnectionErrors     int64 `json:"connection_errors"`
	NetworkTimeouts      int64 `json:"network_timeouts"`
	TLSHandshakeTimeouts int64 `json:"tls_handshake_timeouts"`
	MeanTLSMS            int64 `json:"mean_tls_ms"`
	MeanConnectMS        int64 `json:"mean_connect_ms"`
	ReducedUntil         int64 `json:"reduced_until_unix,omitempty"`
}

// One bounded registry per Store. Traffic through different credentials or
// exits cannot poison a sibling merely because their display labels match.
func (s *Store) siwcConnectionHealth(proxy string, create bool) *SIWCConnectionHealth {
	if s == nil || proxy == "" {
		return nil
	}
	key := sha256.Sum256([]byte(proxy))
	registry := &s.siwcEgress
	registry.mu.RLock()
	node := registry.nodes[key]
	registry.mu.RUnlock()
	if node != nil || !create {
		return node
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if node = registry.nodes[key]; node != nil {
		return node
	}
	if len(registry.nodes) >= siwcEgressLimit {
		cutoff := time.Now().Add(-2 * time.Minute).UnixNano()
		for k, n := range registry.nodes {
			if n.touched.Load() < cutoff {
				delete(registry.nodes, k)
			}
		}
		if len(registry.nodes) >= siwcEgressLimit {
			return nil
		}
	}
	if registry.nodes == nil {
		registry.nodes = make(map[[32]byte]*SIWCConnectionHealth)
	}
	node = &SIWCConnectionHealth{registry: registry}
	node.touched.Store(time.Now().UnixNano())
	registry.nodes[key] = node
	return node
}

func (s *Store) SIWCModelConnectionHealth(proxy string) *SIWCConnectionHealth {
	return s.siwcConnectionHealth(proxy, true)
}

// Observe a successful GotConn, or a confirmed pre-GotConn network failure.
// Reused sockets contribute to volume but say nothing about fresh TLS health.
func (n *SIWCConnectionHealth) Observe(now time.Time, reused bool, wait, tls time.Duration, failure string) {
	if n == nil {
		return
	}
	switch failure {
	case "", "dial", "tcp_connect", "proxy_connect", "tls_handshake", "connection_error":
	default:
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	stamp := now.UnixNano()
	n.touched.Store(stamp)
	tick := now.Unix() / 10
	b := &n.buckets[tick%int64(len(n.buckets))]
	if b.tick != tick {
		*b = siwcConnectionBucket{tick: tick}
	}
	if failure == "" && reused {
		b.reused++
		return
	}
	if now.Sub(n.last) > 20*time.Second {
		n.failures = 0
		n.recovery = 0
	}
	n.last = now
	if failure == "" {
		b.fresh++
		b.waitMS += wait.Milliseconds()
		if tls > 0 {
			b.tlsMS += tls.Milliseconds()
			b.tlsSamples++
		}
		n.failures = 0
		if n.until.Load() > stamp {
			n.recovery++
			if n.recovery >= 2 {
				n.until.Store(0)
				n.nextProbe.Store(0)
				n.recovery = 0
			}
		}
		return
	}
	if failure == "connection_error" {
		b.connectionErrors++
	} else {
		b.failed++
	}
	if failure == "tls_handshake" {
		b.tlsFailed++
	}
	n.recovery = 0
	n.failures++
	if n.failures < 3 || n.until.Load() > stamp {
		return
	}
	end := now.Add(siwcEgressCooldown).UnixNano()
	n.nextProbe.Store(now.Add(siwcEgressProbeSpacing).UnixNano())
	n.until.Store(end)
	for prev := n.registry.activeUntil.Load(); prev < end && !n.registry.activeUntil.CompareAndSwap(prev, end); prev = n.registry.activeUntil.Load() {
	}
}

// A recovery sample is an ordinary eligible request. There is never an
// independent dial, and a sole configured route is not disabled.
func (n *SIWCConnectionHealth) reduce(now time.Time, allowSample bool) bool {
	at := now.UnixNano()
	if n == nil || n.until.Load() <= at {
		return false
	}
	next := n.nextProbe.Load()
	return !allowSample || at < next || !n.nextProbe.CompareAndSwap(next, now.Add(siwcEgressProbeSpacing).UnixNano())
}

func (n *SIWCConnectionHealth) snapshot(now time.Time) *SIWCConnectionStats {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	var stats SIWCConnectionStats
	var tls, wait, samples int64
	for _, b := range n.buckets {
		if age := now.Unix()/10 - b.tick; age < 0 || age >= int64(len(n.buckets)) {
			continue
		}
		stats.Connected += b.fresh
		stats.Reused += b.reused
		stats.NetworkTimeouts += b.failed
		stats.ConnectionErrors += b.connectionErrors
		stats.TLSHandshakeTimeouts += b.tlsFailed
		tls += b.tlsMS
		wait += b.waitMS
		samples += b.tlsSamples
	}
	if stats.Connected+stats.Reused+stats.NetworkTimeouts+stats.ConnectionErrors == 0 {
		return nil
	}
	if samples > 0 {
		stats.MeanTLSMS = tls / samples
	}
	if stats.Connected > 0 {
		stats.MeanConnectMS = wait / stats.Connected
	}
	if end := n.until.Load(); end > now.UnixNano() {
		stats.ReducedUntil = time.Unix(0, end).Unix()
	}
	return &stats
}

type siwcAlternateKey struct{}
type siwcAlternate struct {
	previous *SIWCAgentLease
	exclude  string
}

// An alternate is subject to exactly the same account, capacity, registration,
// interval and model checks as the first admission. A failed search is immediate.
func (s *Store) AcquireSIWCAlternate(ctx context.Context, a *Account, previous *SIWCAgentLease, proxy, owner, session, model string, ttl time.Duration) (*SIWCAgentLease, error) {
	if previous == nil || a == nil || previous.ParentAccountID != a.ID() || proxy == "" || !SIWCCapacitySpillover(ctx) ||
		previous.routeOrder != s.siwcRouteOrder.Load() {
		return nil, ErrSIWCAgentBusy
	}
	ctx = context.WithValue(ctx, siwcAlternateKey{}, &siwcAlternate{previous, proxy})
	return s.AcquireSIWCAgent(WithSIWCImmediateAdmission(ctx), a, owner, session, "", model, ttl)
}

type siwcEgressChoice struct {
	parent string
	normal bool
	order  *siwcOrderedRoutes
	retry  *siwcAlternate
}

func (s *Store) egressChoice(ctx context.Context, a *Account, eligible bool, now time.Time) *siwcEgressChoice {
	if !eligible {
		return nil
	}
	retry, _ := ctx.Value(siwcAlternateKey{}).(*siwcAlternate)
	if retry == nil && s.siwcEgress.activeUntil.Load() <= now.UnixNano() {
		return nil
	}
	if _, pinned := SIWCAgentProxyRoutesFromContext(ctx); pinned {
		return nil
	}
	// Account locks must be taken before the child pool lock.
	parent, _ := ctx.Value(siwcRequestProxyKey{}).(string)
	if parent == "" {
		parent = a.GetProxyURL()
	}
	routes := s.siwcProxyRoutes(a, parent, 0, 0, "")
	parent, _ = routes.ModelURL()
	return &siwcEgressChoice{parent: parent, normal: routes.ModelUsesNormal, order: s.siwcRouteOrder.Load(), retry: retry}
}

// Predict only deterministic exits. A dynamically pinned multi-exit group
// is not authority to reassign a registration, nor to choose a direct route.
func (s *Store) candidateModelProxy(choice *siwcEgressChoice, child *siwcAgent) string {
	index := int(child.routeIndex.Load())
	if line := choice.order.line(index); line != nil {
		if line.ID == "primary" {
			return choice.parent
		}
		route := SIWCDedicatedLine(*line)
		if route.available() {
			return route.URL
		}
		return ""
	}
	if route, ok := siwcEnvRouteForIndex(index); ok {
		return route.URL
	}
	pool, manual, group := s.siwcProxyPool.Load(), child.settings.ProxyID, child.settings.ProxyIDs
	if !choice.normal {
		pool, manual, group = s.siwcLocalProxyPool.Load(), child.settings.LocalProxyID, child.settings.LocalProxyIDs
	}
	if pool == nil || !pool.Enabled || (manual == 0 && len(group) == 0) {
		return choice.parent
	}
	if manual == 0 {
		return ""
	}
	if route := pool.route(manual); route.available() {
		return route.URL
	}
	return ""
}

func (s *Store) chooseHealthySibling(p *siwcAgentPool, choice *siwcEgressChoice, selected *siwcAgent, parent int, model string, now time.Time) (*siwcAgent, bool) {
	if choice == nil {
		return selected, false
	}
	if choice.order != s.siwcRouteOrder.Load() {
		return selected, false
	}
	var exclude string
	if choice.retry != nil {
		exclude = choice.retry.exclude
		if choice.order != choice.retry.previous.routeOrder {
			return nil, false
		}
	} else {
		if selected == nil {
			return nil, false
		}
		exclude = s.candidateModelProxy(choice, selected)
		if !s.siwcConnectionHealth(exclude, false).reduce(now, true) {
			return selected, false
		}
	}
	var best *siwcAgent
	for i := range p.agents {
		child := p.agents[(p.cursor+i)%len(p.agents)]
		if (choice.retry != nil && child.id == choice.retry.previous.RegistrationID) ||
			!child.selectable(now, false) || !child.supports(model) || child.inflight >= child.limitAt(parent, now) || !requestIntervalReady(&child.requestInterval, now) {
			continue
		}
		url := s.candidateModelProxy(choice, child)
		if url == "" || url == exclude || s.siwcConnectionHealth(url, false).reduce(now, false) {
			continue
		}
		if best == nil || float64(child.inflight)/float64(child.limitAt(parent, now)) < float64(best.inflight)/float64(best.limitAt(parent, now)) {
			best = child
		}
	}
	if best == nil && choice.retry == nil {
		return selected, false
	}
	return best, best != nil
}
