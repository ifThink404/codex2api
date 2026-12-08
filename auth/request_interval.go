package auth

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
)

type requestIntervalPolicy struct {
	duration time.Duration
	epoch    uint64
}

var requestIntervalPolicyValue atomic.Pointer[requestIntervalPolicy]
var requestIntervalPolicyMu sync.Mutex

// A hot update only publishes immutable settings: no account scan, timer or queue.
func SetRequestIntervalSettings(enabled bool, milliseconds int) {
	requestIntervalPolicyMu.Lock()
	defer requestIntervalPolicyMu.Unlock()
	var duration time.Duration
	if enabled {
		duration = time.Duration(database.NormalizeRequestIntervalMS(milliseconds)) * time.Millisecond
	}
	old := requestIntervalPolicyValue.Load()
	if old == nil && !enabled || old != nil && old.duration == duration {
		return
	}
	next := &requestIntervalPolicy{duration: duration, epoch: 1}
	if old != nil {
		next.epoch = old.epoch
		if (old.duration == 0) != (duration == 0) {
			next.epoch++
		}
	}
	requestIntervalPolicyValue.Store(next)
}

func RequestIntervalEnabled() bool {
	p := requestIntervalPolicyValue.Load()
	return p != nil && p.duration > 0
}

// Lazily allocated per execution identity. Only fresh admissions advance last;
// affinity reuse, HTTP retries and WS handshakes never wait or advance it.
type requestIntervalGate struct {
	mu    sync.Mutex
	last  time.Time
	epoch uint64
}

func requestIntervalReady(slot *atomic.Pointer[requestIntervalGate], now time.Time) bool {
	p := requestIntervalPolicyValue.Load()
	if p == nil || p.duration == 0 {
		return true
	}
	g := slot.Load()
	if g == nil {
		return true
	}
	g.mu.Lock()
	ready := g.epoch != p.epoch || !now.Before(g.last.Add(p.duration))
	g.mu.Unlock()
	return ready
}

func reserveRequestInterval(slot *atomic.Pointer[requestIntervalGate], now time.Time) (*requestIntervalGate, bool) {
	p := requestIntervalPolicyValue.Load()
	if p == nil || p.duration == 0 {
		return nil, true
	}
	g := slot.Load()
	if g == nil {
		next := &requestIntervalGate{}
		if slot.CompareAndSwap(nil, next) {
			g = next
		} else {
			g = slot.Load()
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.epoch == p.epoch && now.Before(g.last.Add(p.duration)) {
		return nil, false
	}
	g.last, g.epoch = now, p.epoch
	return g, true
}

func (g *requestIntervalGate) rollback(now time.Time) {
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.last == now {
		g.last = time.Time{}
	}
	g.mu.Unlock()
}

func (p DispatchPolicy) intervalRejected() {
	if p.intervalBlocked != nil {
		p.intervalBlocked.Store(true)
	}
}

func (a *Account) usesSIWCAgentInterval(p DispatchPolicy) bool {
	if p.siwc != nil && p.siwc.applies != nil && !p.siwc.applies(a) {
		return false
	}
	a.mu.RLock()
	enabled := a.SIWCEnabled && a.siwcAgents != nil
	a.mu.RUnlock()
	return enabled
}

func (a *Account) requestAdmissionReady(p DispatchPolicy) bool {
	if !a.siwcRequestCapacity(p) {
		return false
	}
	if p.intervalSticky || !RequestIntervalEnabled() || a.usesSIWCAgentInterval(p) {
		return true
	}
	if requestIntervalReady(&a.requestInterval, time.Now()) {
		return true
	}
	p.intervalRejected()
	return false
}

func (a *Account) reserveFreshRequestInterval(p DispatchPolicy, now time.Time) (*requestIntervalGate, bool) {
	if p.intervalSticky || !RequestIntervalEnabled() || a.usesSIWCAgentInterval(p) {
		return nil, true
	}
	g, ok := reserveRequestInterval(&a.requestInterval, now)
	if !ok {
		p.intervalRejected()
	}
	return g, ok
}

// Only called for a rejected candidate when building its diagnostic. Do not
// report a fresh-admission clock as SIWC concurrency exhaustion.
func (a *Account) requestAdmissionRejectionReason(p DispatchPolicy) string {
	if RequestIntervalEnabled() {
		var blocked atomic.Bool
		p.intervalBlocked = &blocked
		a.requestAdmissionReady(p)
		if blocked.Load() {
			return "request_interval_exhausted"
		}
	}
	return "siwc_agent_concurrency_exhausted"
}

var ErrRequestInterval = errors.New("no identity ready for a new request admission")
