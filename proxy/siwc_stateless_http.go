package proxy

import (
	"context"
	"encoding/json"
	"hash/maphash"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

const (
	siwcPoolCapacityHTTP = "pool_capacity_http"
	siwcEdgeCooldownHTTP = "edge_ws_cooldown_http"
)

var siwcHTTPLoadSeed = maphash.MakeSeed()

// Only fallback reservations and transport creation/retirement take a shard
// lock. Ordinary HTTP requests already count themselves in entry.inflight.
type siwcHTTPLoad struct {
	mu      sync.Mutex
	egress  map[string]*siwcHTTPEgress
	pending atomic.Int64
}

type siwcHTTPEgress struct {
	pending int
	entries []*siwcTransportEntry
}

func (p *siwcTransportPools) httpLoadFor(proxy string) *siwcHTTPLoad {
	return &p.httpLoad[maphash.String(siwcHTTPLoadSeed, proxy)%uint64(len(p.httpLoad))]
}

func (l *siwcHTTPLoad) egressLocked(proxy string) *siwcHTTPEgress {
	if load := l.egress[proxy]; load != nil {
		return load
	}
	if l.egress == nil {
		l.egress = make(map[string]*siwcHTTPEgress)
	}
	load := new(siwcHTTPEgress)
	l.egress[proxy] = load
	return load
}

func (g *siwcHTTPEgress) occupancy() int64 {
	used := int64(g.pending)
	for _, e := range g.entries {
		used += e.inflight.Load()
	}
	return used
}

func (l *siwcHTTPLoad) register(e *siwcTransportEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	g := l.egressLocked(e.proxyKey)
	if !slices.Contains(g.entries, e) {
		g.entries = append(g.entries, e)
	}
}

func (l *siwcHTTPLoad) forgetIdle(e *siwcTransportEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	g := l.egress[e.proxyKey]
	if g == nil || e.inflight.Load() != 0 {
		return
	}
	if i := slices.Index(g.entries, e); i >= 0 {
		g.entries = slices.Delete(g.entries, i, i+1)
	}
	if len(g.entries) == 0 && g.pending == 0 {
		delete(l.egress, e.proxyKey)
	}
}

// This private routing result is consumed before reaching any protocol writer.
// A transfer converts one reservation into one measured request under the same lock.
type siwcHTTPReservation struct {
	load            *siwcHTTPLoad
	proxy, decision string
	held            bool // guarded by load.mu
}
type siwcHTTPReservationKey struct{}

func (r *siwcHTTPReservation) Error() string { return r.decision }

func (r *siwcHTTPReservation) giveBack(entry *siwcTransportEntry) bool {
	l := r.load
	l.mu.Lock()
	defer l.mu.Unlock()
	if !r.held {
		return false
	}
	r.held = false
	g := l.egress[r.proxy]
	if entry != nil {
		entry.inflight.Add(1)
		// A client handed out before retirement may start after it drained.
		if entry.retired.Load() && !slices.Contains(g.entries, entry) {
			g.entries = append(g.entries, entry)
		}
	}
	g.pending--
	l.pending.Add(-1)
	if len(g.entries) == 0 && g.pending == 0 {
		delete(l.egress, r.proxy)
	}
	return true
}

func (r *siwcHTTPReservation) release() { r.giveBack(nil) }

func (e *siwcExecutor) reserveHTTP(proxy, decision string) *siwcHTTPReservation {
	if e.transports.closed.Load() {
		return nil
	}
	proxy = strings.TrimSpace(proxy)
	limit := currentRuntimeSettings().SIWCHTTPMaxConnections
	load := e.transports.httpLoadFor(proxy)
	load.mu.Lock()
	defer load.mu.Unlock()
	g := load.egressLocked(proxy)
	if g.occupancy() >= int64(max(1, limit-limit/8)) {
		return nil
	}
	g.pending++
	load.pending.Add(1)
	return &siwcHTTPReservation{load: load, proxy: proxy, decision: decision, held: true}
}

// Populated during the existing validated history walk. No extra body scan,
// hash, image parsing or retained payload is needed for transport selection.
type siwcHistoryRequestFacts struct {
	promptSeed              string // Request-local. Never copy raw cache-key text into a route.
	implicitPrompt, prewarm bool
	originalItems           []json.RawMessage // Borrowed before replay strips optional search identifiers.
	cachedPrefix            int
	unverifiedTaskIDs       map[string]bool
	previousID              string
	conversation            bool
	inspectSearch           bool
	searchDeclared          bool
	tryLiveSocket           bool              // Defer a permitted cache-miss restart until the producer lookup.
	ownedHistory            []json.RawMessage // Borrowed only for a fallback's same-grant proof.
	// Only executeAttempt requests the validated fields. They never leave this
	// credential attempt or enter a connection, cache or streaming goroutine.
	deferEncoding bool
	incoming      *siwcInboundEnvelope
	source        []byte
	expanded      *siwcPreparedRequest
}

func (f *siwcHistoryRequestFacts) fullBody(raw []byte) []byte {
	if f.expanded != nil {
		return f.expanded.marshal()
	}
	return raw
}

func siwcSupplementedSessionHTTPCandidate(ctx context.Context) bool {
	binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	return binding != nil && binding.supplementedSessionHTTP
}

const siwcKeyTransportPreferenceContextKey = "siwc_key_supplemented_session_http"

// Match the usage page's supplemented-prefix badge before any outbound identity
// is generated. Reuse captured ingress facts; never hash/scan conversation text.
func siwcKeySupplementedSessionHTTP(c *gin.Context, signals codexSessionGraphSignals) bool {
	if c == nil {
		return false
	}
	value, _ := c.Get(contextAPIKeyRow)
	key, _ := value.(*database.APIKeyRow)
	if key == nil {
		return false
	}
	enabled := key.Limits.SupplementedSessionHTTP
	if fresh, ok := c.Get(siwcKeyTransportPreferenceContextKey); ok {
		if current, valid := fresh.(bool); valid {
			enabled = current
		}
	}
	if !enabled {
		return false
	}
	return siwcSessionNeedsSupplement(c, signals)
}

// Shared by convergence and the key's independent HTTP preference. This uses
// the same ingress facts as the usage page's supplemented-session badge.
func siwcSessionNeedsSupplement(c *gin.Context, signals codexSessionGraphSignals) bool {
	if c == nil {
		return false
	}
	if value, exists := c.Get(usageRequestDiagnosticsContextKey); exists {
		if state, ok := value.(*usageRequestDiagnostics); ok && state != nil && state.rootCaptured {
			return state.SessionIDPrefix == "" || state.SessionIDPrefixSource != ""
		}
	}
	return requestSessionIDPrefixFromSignals(signals) == ""
}

type siwcRoutingCounters struct {
	agentTasksCompletedAfterOmission, agentTasksNotExecuted, agentPrewarmSkipped atomic.Uint64

	edgeRetrySent, edgeRetryCompleted                               atomic.Uint64
	upgradeAttempts, recoveryProbes, edgeDenials                    atomic.Uint64
	compatibilityDials, compatibilityOpened, compatibilityCompleted atomic.Uint64
	upgradesInFlight                                                atomic.Int64
	supplementedSessionHTTP                                         atomic.Uint64
	capacityHTTP                                                    atomic.Uint64
	edgeWSCooldownHTTP                                              atomic.Uint64
	wsOpened                                                        atomic.Uint64
	wsReused                                                        atomic.Uint64
	convergedWSReused                                               atomic.Uint64
	readInitialRetries, readInitialRecovered                        atomic.Uint64
}

type SIWCRoutingPerformance struct {
	AgentTasksCompletedAfterOmission uint64 `json:"agent_tasks_completed_after_omission"`
	AgentTasksNotExecuted            uint64 `json:"agent_tasks_not_executed"`
	AgentPrewarmSkipped              uint64 `json:"agent_prewarm_skipped"`

	EdgeRetrySent           uint64 `json:"edge_retry_sent"`
	EdgeRetryCompleted      uint64 `json:"edge_retry_completed"`
	EdgeRetryWaiting        int32  `json:"edge_retry_waiting"`
	UpgradeAttempts         uint64 `json:"upgrade_attempts"`
	UpgradesInFlight        int64  `json:"upgrades_in_flight"`
	RecoveryProbes          uint64 `json:"recovery_probes"`
	EdgeDenials             uint64 `json:"edge_denials"`
	CompatibilityDials      uint64 `json:"cooldown_compatibility_dials"`
	CompatibilityOpened     uint64 `json:"cooldown_compatibility_opened"`
	CompatibilityCompleted  uint64 `json:"cooldown_compatibility_completed"`
	SupplementedSessionHTTP uint64 `json:"supplemented_session_http"`
	CapacityHTTP            uint64 `json:"capacity_http"`
	EdgeWSCooldownHTTP      uint64 `json:"edge_ws_cooldown_http"`
	WSOpened                uint64 `json:"ws_opened"`
	WSReused                uint64 `json:"ws_reused"`
	ConvergedWSReused       uint64 `json:"converged_ws_reused"`
	ReadInitialRetries      uint64 `json:"read_initial_retries"`
	ReadInitialRecovered    uint64 `json:"read_initial_recovered"`
}

func (c *siwcRoutingCounters) snapshot() SIWCRoutingPerformance {
	return SIWCRoutingPerformance{
		AgentTasksCompletedAfterOmission: c.agentTasksCompletedAfterOmission.Load(),
		AgentTasksNotExecuted:            c.agentTasksNotExecuted.Load(),
		AgentPrewarmSkipped:              c.agentPrewarmSkipped.Load(),

		EdgeRetrySent: c.edgeRetrySent.Load(), EdgeRetryCompleted: c.edgeRetryCompleted.Load(),
		UpgradeAttempts:         c.upgradeAttempts.Load(),
		UpgradesInFlight:        c.upgradesInFlight.Load(),
		RecoveryProbes:          c.recoveryProbes.Load(),
		EdgeDenials:             c.edgeDenials.Load(),
		CompatibilityDials:      c.compatibilityDials.Load(),
		CompatibilityOpened:     c.compatibilityOpened.Load(),
		CompatibilityCompleted:  c.compatibilityCompleted.Load(),
		SupplementedSessionHTTP: c.supplementedSessionHTTP.Load(),
		CapacityHTTP:            c.capacityHTTP.Load(),
		EdgeWSCooldownHTTP:      c.edgeWSCooldownHTTP.Load(),
		WSOpened:                c.wsOpened.Load(),
		WSReused:                c.wsReused.Load(),
		ConvergedWSReused:       c.convergedWSReused.Load(),
		ReadInitialRetries:      c.readInitialRetries.Load(),
		ReadInitialRecovered:    c.readInitialRecovered.Load(),
	}
}
