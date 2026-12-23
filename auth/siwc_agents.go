package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
)

const siwcAgentBindingTTL = 10 * time.Minute

func inheritLegacySIWCCatalog(row *database.AccountRow, agents []database.SIWCAgentRecord) {
	for i := range agents {
		if agents[i].Record.ID == row.GetCredential(SIWCRegistrationCredentialKey) && agents[i].Settings.CatalogAt == "" && row.GetCredential("siwc_models_updated_at") != "" {
			agents[i].Settings.Catalog = row.GetCredentialStringSlice("models")
			agents[i].Settings.CatalogAt = row.GetCredential("siwc_models_updated_at")
		}
	}
}

type siwcAgent struct {
	id                  string
	routeIndex          atomic.Int32
	settings            database.SIWCAgentSettings
	credential          *SIWCCredentials
	revision            int64
	inflight            int
	deleting            bool
	cooldown            time.Time
	failure             string
	requests            map[uint64]*SIWCAgentRequest
	buckets             [5]siwcAgentBucket
	lastFirstMS         int64
	warmupPending       bool
	warmupUntil         time.Time
	warmupTimer         *time.Timer
	warmupGeneration    uint64
	firstUsedAtMS       int64
	warmupRevision      int64
	warmupWrites        int
	warmupDirty         bool
	requestInterval     atomic.Pointer[requestIntervalGate]
	normalProxyInflight map[int64]int
	localProxyInflight  map[int64]int
	proxyCursor         uint64
}
type siwcAgentBucket struct {
	minute              int64
	requests, successes int
}
type siwcAgentBinding struct {
	id                    string
	until                 time.Time
	active                int
	generation            uint64
	proxyID, localProxyID int64
}
type siwcAgentPool struct {
	mu                  sync.Mutex
	warmupDB            *database.DB
	warmupAccountID     int64
	warmupExpired       func()
	warmupWriteHead     *siwcWarmupWrite
	warmupWriteTail     *siwcWarmupWrite
	warmupStopped       bool
	warmupNotifyRunning bool
	warmupNotifyAgain   bool
	warmupRetryTimer    *time.Timer
	agents              []*siwcAgent
	primaryID           string
	bindings            map[string]siwcAgentBinding
	bindingOrder        []string
	bindingNext         int
	bindingGeneration   uint64
	waiters             int
	total               int
	sequence            uint64
	cursor              int
	changed             chan struct{}
}

type SIWCAgentRequest struct {
	ID        string    `json:"id"`
	Model     string    `json:"model"`
	Phase     string    `json:"phase"`
	StartedAt time.Time `json:"started_at"`
}
type SIWCAgentSnapshot struct {
	orderedLine  *database.SIWCRouteLine
	OrderedRoute bool                      `json:"ordered_route,omitempty"`
	RouteLabel   string                    `json:"route_label,omitempty"`
	ID           string                    `json:"id"`
	Revision     int64                     `json:"revision"`
	LastGateway  *database.SIWCGatewayInfo `json:"last_gateway,omitempty"`
	database.SIWCAgentSettings
	Warmup             bool               `json:"warmup"`
	WarmupPending      bool               `json:"warmup_pending"`
	WarmupUntil        time.Time          `json:"warmup_until"`
	Status             string             `json:"status"`
	Inflight           int                `json:"inflight"`
	Limit              int                `json:"limit"`
	WaitingWS          int                `json:"waiting_ws"`
	CooldownUntil      time.Time          `json:"cooldown_until"`
	ExpiresAt          time.Time          `json:"expires_at"`
	Requests5m         int                `json:"requests_5m"`
	Successes5m        int                `json:"successes_5m"`
	LastFirstMS        int64              `json:"last_first_ms"`
	Failure            string             `json:"failure,omitempty"`
	RefreshRetryAfter  time.Time          `json:"refresh_retry_after"`
	RefreshAttemptedAt time.Time          `json:"refresh_attempted_at"`
	RouteGroup         string             `json:"route_group,omitempty"`
	ModelEgress        *SIWCModelEgress   `json:"model_egress,omitempty"`
	RefreshEgress      string             `json:"refresh_egress,omitempty"`
	RefreshError       string             `json:"refresh_error,omitempty"`
	Requests           []SIWCAgentRequest `json:"requests"`
}
type SIWCAgentSelection struct {
	RegistrationID string `json:"registration_id"`
	Label          string `json:"label,omitempty"`
	Reason         string `json:"selection_reason"`
	Inflight       int    `json:"inflight_at_acquire"`
	Limit          int    `json:"limit"`
	QueueMS        int64  `json:"queue_ms"`
	Changed        bool   `json:"changed"`
}
type SIWCAgentLease struct {
	SIWCAgentSelection
	ParentAccountID                       int64 `json:"-"` // Immutable owner at acquisition.
	streaming                             atomic.Bool
	reusedBinding                         bool // Existing session, response or parent binding selected this registration.
	routeOrder                            *siwcOrderedRoutes
	routeIndex                            int
	proxyID, localProxyID                 int64 // actual exits at admission, never diagnostic fields
	affinityProxyID, affinityLocalProxyID int64 // retained while a child pool is disabled
	pool                                  *siwcAgentPool
	agent                                 *siwcAgent
	number                                uint64
	onChange                              func()
	once                                  sync.Once
	stop                                  func() bool
	affinity                              string
	affinityTTL                           time.Duration
	affinityGeneration                    uint64
	rootAffinity                          string
	rootGeneration                        uint64
	model                                 string
	started                               time.Time
	success                               bool
	ignoreHealth                          bool // guarded by pool.mu
	outcomeMinute                         int64
	released                              bool // guarded by pool.mu; the outcome is already in buckets
	credentialRevision                    atomic.Int64
	credentialDB                          *database.DB
	credentialFailure                     atomic.Bool
	warmupFailure                         atomic.Bool
	confirmUsageTrial                     func()
	usageLimitFailure                     atomic.Bool
	warmupExpired                         func()
}
type siwcAgentLeaseKey struct{}
type siwcRegistrationKey struct{}
type siwcRequestProxyKey struct{}
type siwcManualTestKey struct{}
type siwcParentSessionKey struct{}

// Set only after the proxy has resolved a passive request's parent session.
// A child using another model still belongs to its parent's registration.
func WithSIWCParentSession(ctx context.Context, related bool) context.Context {
	return context.WithValue(ctx, siwcParentSessionKey{}, related)
}

// Only administrator test handlers set this in-process marker. It bypasses
// scheduling switches without changing them or bypassing credentials/capacity.
func WithSIWCManualTest(ctx context.Context) context.Context {
	return context.WithValue(ctx, siwcManualTestKey{}, true)
}

func WithSIWCRequestProxy(ctx context.Context, proxy string) context.Context {
	return context.WithValue(ctx, siwcRequestProxyKey{}, proxy)
}

func (a *Account) SIWCAgentRevision(id string) int64 {
	p := a.siwcPool()
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, child := range p.agents {
		if child.id == id {
			return child.revision
		}
	}
	return 0
}
func (a *Account) SIWCAgentCounts() (int, int) {
	now := time.Now()
	a.mu.RLock()
	p, paused := a.siwcAgents, a.siwcUsageLimitedLocked(now)
	a.mu.RUnlock()
	if p == nil {
		return 0, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if paused {
		return len(p.agents), 0
	}
	ready := 0
	for _, child := range p.agents {
		if child.healthy(now) {
			ready++
		}
	}
	return len(p.agents), ready
}

// Admin-only callers validate the registration's parent before using this.
func WithSIWCRegistration(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, siwcRegistrationKey{}, id)
}
func SIWCAgentFromContext(ctx context.Context) *SIWCAgentLease {
	v, _ := ctx.Value(siwcAgentLeaseKey{}).(*SIWCAgentLease)
	return v
}
func WithSIWCAgentLease(ctx context.Context, l *SIWCAgentLease) context.Context {
	return context.WithValue(ctx, siwcAgentLeaseKey{}, l)
}

func newSIWCAgentPool() *siwcAgentPool {
	return &siwcAgentPool{bindings: make(map[string]siwcAgentBinding), changed: make(chan struct{})}
}
func (p *siwcAgentPool) signalLocked() { close(p.changed); p.changed = make(chan struct{}) }

var siwcAgentTransportCleanup struct {
	sync.RWMutex
	listeners []func(registrationID string)
}

// RegisterSIWCAgentTransportCleanup lets the transport layer retire pooled
// connections when a registration leaves its pool. An empty ID means every
// agent-scoped pool (for example when a SIWC route proxy URL changes).
func RegisterSIWCAgentTransportCleanup(fn func(registrationID string)) {
	if fn == nil {
		return
	}
	siwcAgentTransportCleanup.Lock()
	siwcAgentTransportCleanup.listeners = append(siwcAgentTransportCleanup.listeners, fn)
	siwcAgentTransportCleanup.Unlock()
}

func notifySIWCAgentTransportCleanup(registrationID string) {
	siwcAgentTransportCleanup.RLock()
	listeners := siwcAgentTransportCleanup.listeners
	siwcAgentTransportCleanup.RUnlock()
	for _, fn := range listeners {
		fn(registrationID)
	}
}

func (p *siwcAgentPool) merge(records []database.SIWCAgentRecord, primaryID ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(primaryID) != 0 {
		p.primaryID = primaryID[0]
	}
	old := make(map[string]*siwcAgent, len(p.agents))
	for _, a := range p.agents {
		old[a.id] = a
	}
	next := make([]*siwcAgent, 0, len(records))
	for _, r := range records {
		v, err := SIWCCredentialsFromRecord(r.Record)
		if err != nil {
			continue
		}
		a := old[r.Record.ID]
		delete(old, r.Record.ID)
		if a == nil {
			a = &siwcAgent{id: r.Record.ID, requests: make(map[uint64]*SIWCAgentRequest)}
			p.applyWarmupStateLocked(a, r.Warmup)
		} else if r.Warmup.Revision > a.warmupRevision && !a.warmupDirty && a.warmupWrites == 0 {
			p.applyWarmupStateLocked(a, r.Warmup)
		}
		// A concurrent refresh may have published a newer revision already.
		if r.Record.Revision > a.revision || a.credential == nil {
			if r.Record.Revision > a.revision && v.RefreshError == "" {
				a.cooldown, a.failure = time.Time{}, ""
			}
			a.credential, a.revision = v, r.Record.Revision
		}
		a.settings = r.Settings
		next = append(next, a)
	}
	removed := make([]string, 0, len(old))
	for _, previous := range old {
		previous.stopWarmupTimerLocked()
		removed = append(removed, previous.id)
	}
	assignSIWCAgentRouteIndices(next, p.primaryID)
	p.agents = next
	p.signalLocked()
	if len(removed) == 0 {
		return
	}
	// Notify outside the pool lock; transport retirement takes its own pool locks.
	p.mu.Unlock()
	for _, id := range removed {
		notifySIWCAgentTransportCleanup(id)
	}
	p.mu.Lock()
}
func (a *siwcAgent) healthy(now time.Time) bool {
	return a.selectable(now, false)
}
func (a *siwcAgent) selectable(now time.Time, manualTest bool) bool {
	return !a.deleting && (a.settings.Enabled || manualTest) && a.credential.usableAt(now) && a.credential.PlanUsageEnabled() && !now.Before(a.cooldown)
}
func (a *siwcAgent) supports(model string) bool {
	if !routeModelMatches(a.settings.Models, model) {
		return false
	}
	if a.settings.CatalogAt == "" || model == "" {
		return true
	}
	for _, m := range a.settings.Catalog {
		if m == model {
			return true
		}
	}
	return false
}
func (a *siwcAgent) limit(parent int) int { return a.limitAt(parent, time.Now()) }

func (a *siwcAgent) limitAt(parent int, now time.Time) int {
	if a.warming(now) {
		cap, _ := siwcWarmupSettings()
		parent = min(parent, cap)
	}
	return parent
}

// The account setting is the per-agent default, never the already aggregated
// pool limit. Keeping these separate prevents capacity from multiplying again
// on each scheduler update or credential refresh.
func (a *Account) siwcDefaultConcurrencyLocked(fallback int64) int64 {
	if a.siwcAgentConcurrencyLimit > 0 {
		return a.siwcAgentConcurrencyLimit
	}
	if a.BaseConcurrencyEffective > 0 {
		return a.BaseConcurrencyEffective
	}
	return a.effectiveBaseConcurrencyLocked(fallback)
}

func (a *Account) GetSIWCDefaultConcurrencyLimit() int64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.siwcDefaultConcurrencyLocked(1)
}

func (p *siwcAgentPool) capacityLocked(perAgent int, now time.Time, manualTest bool) int64 {
	if perAgent <= 0 {
		return 0
	}
	var total int64
	for _, child := range p.agents {
		if !child.selectable(now, manualTest) {
			continue
		}
		limit := int64(child.limitAt(perAgent, now))
		if total > math.MaxInt64-limit {
			return math.MaxInt64
		}
		total += limit
	}
	return total
}

func (p *siwcAgentPool) capacity(perAgent int, now time.Time) int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.capacityLocked(perAgent, now, false)
}

func (a *Account) siwcSchedulerCapacityLocked(baseLimit, limit int64, now time.Time, available bool) (int64, bool) {
	if !a.SIWCEnabled || a.siwcAgents == nil {
		return limit, available
	}
	if a.healthTierLocked() == HealthTierBanned {
		return 0, false
	}
	perAgent := int(a.siwcDefaultConcurrencyLocked(baseLimit))
	limit = a.siwcQuotaCapacityLocked(a.siwcAgents.capacity(perAgent, now), now)
	if a.siwcUsageTrialLocked(now) {
		a.siwcAgents.mu.Lock()
		available = available && a.siwcAgents.total == 0
		a.siwcAgents.mu.Unlock()
	}
	return limit, available && a.siwcAgents.available("", true, perAgent)
}

func (p *siwcAgentPool) available(model string, capacity bool, parent int) bool {
	return p.availableForRequest(model, capacity, parent, false)
}
func (p *siwcAgentPool) availableForRequest(model string, capacity bool, parent int, manualTest bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if capacity && int64(p.total) >= p.capacityLocked(parent, now, manualTest) {
		return false
	}
	for _, a := range p.agents {
		if a.selectable(now, manualTest) && a.supports(model) && (!capacity || a.inflight < a.limitAt(parent, now)) {
			return true
		}
	}
	return false
}
func (a *Account) siwcReadyLocked() bool {
	if a.siwcAgents != nil {
		return a.siwcAgents.available("", false, 1)
	}
	return a.SIWCGranted && a.SIWCRegistrationID != "" && a.SIWCAccessToken != "" && a.SIWCExpiresAt.After(time.Now().Add(10*time.Second))
}
func (a *Account) siwcPool() *siwcAgentPool { a.mu.RLock(); defer a.mu.RUnlock(); return a.siwcAgents }

// SIWCAgentSupportsModel validates a particular registration, not the union of
// its siblings' models. Administrator tests must never silently switch grants.
func (a *Account) SIWCAgentSupportsModel(id, model string) bool {
	p := a.siwcPool()
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, child := range p.agents {
		if child.id == id {
			return child.supports(model)
		}
	}
	return false
}
func (s *Store) siwcAgentChanged(a *Account) {
	if a == nil || a.removed.Load() {
		return
	}
	a.mu.Lock()
	a.recomputeSchedulerLocked(atomic.LoadInt64(&s.maxConcurrency))
	a.mu.Unlock()
	s.fastSchedulerUpdate(a)
}
func siwcBindingKey(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		fmt.Fprintf(h, "%d:%s", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}
func (p *siwcAgentPool) bindLocked(key, id string, ttl ...time.Duration) {
	if key == "" {
		return
	}
	if _, exists := p.bindings[key]; !exists {
		// A bounded FIFO avoids scanning thousands of bindings on every request.
		if len(p.bindingOrder) < 4096 {
			p.bindingOrder = append(p.bindingOrder, key)
		} else {
			// Response-ID churn must not evict a session still serving a request.
			checked := 0
			for checked < len(p.bindingOrder) && p.bindings[p.bindingOrder[p.bindingNext]].active > 0 {
				p.bindingNext = (p.bindingNext + 1) % len(p.bindingOrder)
				checked++
			}
			if checked == len(p.bindingOrder) {
				return
			}
			delete(p.bindings, p.bindingOrder[p.bindingNext])
			p.bindingOrder[p.bindingNext] = key
			p.bindingNext = (p.bindingNext + 1) % 4096
		}
	}
	duration := siwcAgentBindingTTL
	if len(ttl) > 0 {
		duration = max(duration, ttl[0])
	}
	binding := p.bindings[key]
	if binding.id != id {
		p.bindingGeneration++
		binding = siwcAgentBinding{id: id, generation: p.bindingGeneration}
	}
	binding.until = time.Now().Add(duration)
	p.bindings[key] = binding
}

// One parent remains one entry in the existing account index. Selection and
// reservation within that parent happen under this short, process-local lock.
func (s *Store) AcquireSIWCAgent(ctx context.Context, a *Account, owner, session, previous, model string, idleTTL ...time.Duration) (*SIWCAgentLease, error) {
	if a != nil && a.removed.Load() {
		return nil, errors.New("account is no longer available")
	}
	if len(model) > 200 || len(previous) > 1024 || len(session) > 1024 {
		return nil, errors.New("SIWC routing identifier too long")
	}
	// A manual test reports the upstream result without resuming business dispatch.
	manualTest, _ := ctx.Value(siwcManualTestKey{}).(bool)
	p := a.siwcPool()
	if p == nil {
		if !manualTest && a.SIWCUsageLimited() {
			return nil, ErrSIWCUsageLimited
		}
		if !manualTest && a.SIWCTestAuthorizationError() != "" {
			return nil, errors.New("SIWC authorization test failed; retest or reset account status")
		}
		return nil, nil
	} // legacy test/unsaved account
	explicit, _ := ctx.Value(siwcRegistrationKey{}).(string)
	affinityTTL := siwcAgentBindingTTL
	if len(idleTTL) > 0 {
		affinityTTL = max(affinityTTL, idleTTL[0])
	}
	spillover := SIWCCapacitySpillover(ctx) && !manualTest && explicit == ""
	parentSession, _ := ctx.Value(siwcParentSessionKey{}).(bool)
	alternate, _ := ctx.Value(siwcAlternateKey{}).(*siwcAlternate)
	affinity, priorKey, rootKey := siwcAgentRoutingKeys(owner, session, previous, model)
	started := time.Now()
	immediate, _ := ctx.Value(siwcImmediateAdmissionKey{}).(bool)
	var deadline <-chan time.Time
	if !immediate {
		timer := time.NewTimer(30 * time.Second)
		defer timer.Stop()
		deadline = timer.C
		p.mu.Lock()
		p.waiters++
		p.mu.Unlock()
		defer func() { p.mu.Lock(); p.waiters--; p.mu.Unlock() }()
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		select {
		case <-deadline:
			return nil, errors.New("SIWC agent queue timed out")
		default:
		}
		if !manualTest && a.SIWCTestAuthorizationError() != "" {
			return nil, errors.New("SIWC authorization test failed; retest or reset account status")
		}
		if !manualTest && a.SIWCUsageLimited() {
			return nil, ErrSIWCUsageLimited
		}
		// Re-read hot settings before taking the pool lock (account -> pool).
		parent := int(a.GetSIWCDefaultConcurrencyLimit())
		choice := s.egressChoice(ctx, a, spillover && !parentSession && previous == "", time.Now())
		if alternate != nil && choice == nil {
			return nil, ErrSIWCAgentBusy
		}
		// Recheck the quota while taking the reservation lock, in account
		// -> pool order. A concurrent rejection may have arrived since selection.
		a.mu.RLock()
		p.mu.Lock()
		now := time.Now()
		paused := !manualTest && a.siwcUsageLimitedLocked(now)
		trial := !manualTest && a.siwcUsageTrialLocked(now)
		version, deadlineAt := a.siwcUsageLimitVersion, a.CooldownUtil
		a.mu.RUnlock()
		if paused {
			p.mu.Unlock()
			return nil, ErrSIWCUsageLimited
		}
		if err := ctx.Err(); err != nil {
			p.mu.Unlock()
			return nil, err
		}
		if a.removed.Load() || p.warmupStopped {
			p.mu.Unlock()
			return nil, errors.New("account is no longer available")
		}
		// The parent may be disabled after account selection, while this request
		// waits for a child slot. Existing leases and explicit admin tests may
		// finish; new production leases cannot start.
		if !manualTest && atomic.LoadInt32(&a.DispatchPaused) != 0 {
			p.mu.Unlock()
			return nil, errors.New("SIWC parent account is disabled")
		}
		prior, reason, parentBound := p.priorForRequestLocked(affinity, priorKey, rootKey, parentSession && explicit == "", now)
		if explicit != "" {
			prior, reason = explicit, "admin_selected"
		}
		var selected *siwcAgent
		stickyBusy := false
		intervalBlocked := false
		fresh := false
		for _, child := range p.agents {
			if child.id == prior && child.selectable(now, manualTest) && child.supports(model) {
				if child.inflight < child.limitAt(parent, now) {
					selected = child
				} else {
					stickyBusy = true
				}
				break
			}
		}
		if selected == nil && explicit == "" && ((!stickyBusy && !parentBound) || spillover) {
			fresh = true
			for i := 0; i < len(p.agents); i++ {
				idx := (p.cursor + i) % len(p.agents)
				child := p.agents[idx]
				if !child.selectable(now, manualTest) || !child.supports(model) || child.inflight >= child.limitAt(parent, now) {
					continue
				}
				if !requestIntervalReady(&child.requestInterval, now) {
					intervalBlocked = true
					continue
				}
				if selected == nil || float64(child.inflight)/float64(child.limitAt(parent, now)) < float64(selected.inflight)/float64(selected.limitAt(parent, now)) {
					selected = child
				}
			}
			if selected != nil {
				reason = "least_occupied"
				if prior != "" {
					reason = "recovery"
					if spillover {
						reason = "capacity_spillover"
					}
				}
			}
		}
		order := s.siwcRouteOrder.Load()
		if choice != nil && !parentBound && order == choice.order {
			if sibling, changed := s.chooseHealthySibling(p, choice, selected, parent, model, now); changed {
				selected, fresh, reason = sibling, true, "egress_recovery"
				if alternate != nil {
					reason = "egress_pre_send_retry"
				}
			}
		}
		if alternate != nil && reason != "egress_pre_send_retry" {
			p.mu.Unlock()
			return nil, ErrSIWCAgentBusy
		}
		if selected != nil && (!trial || p.total == 0) && int64(p.total) < p.capacityLocked(parent, now, manualTest) {
			if fresh {
				if _, ok := reserveRequestInterval(&selected.requestInterval, now); !ok {
					p.mu.Unlock()
					return nil, ErrRequestInterval
				}
			}
			if selected.warmupPending {
				starter := &SIWCAgentLease{pool: p, agent: selected, warmupExpired: p.warmupExpired}
				starter.startWarmupLocked(now)
			}
			p.total++
			selected.inflight++
			p.sequence++
			for i, candidate := range p.agents {
				if candidate == selected {
					p.cursor = (i + 1) % len(p.agents)
					break
				}
			}
			n := p.sequence
			selected.requests[n] = &SIWCAgentRequest{ID: fmt.Sprintf("%d", n), Model: model, Phase: "credentials", StartedAt: now}
			l := &SIWCAgentLease{routeOrder: order, routeIndex: int(selected.routeIndex.Load()), ParentAccountID: a.ID(), SIWCAgentSelection: SIWCAgentSelection{RegistrationID: selected.id, Label: selected.settings.Label, Reason: reason, Inflight: selected.inflight, Limit: selected.limitAt(parent, now), QueueMS: time.Since(started).Milliseconds(), Changed: prior != "" && prior != selected.id}, pool: p, agent: selected, number: n, affinity: affinity, model: model, started: now, onChange: func() { s.siwcAgentChanged(a) }}
			l.credentialRevision.Store(selected.revision)
			l.credentialDB = s.db
			if trial {
				l.confirmUsageTrial = func() { s.confirmSIWCUsageTrial(a, version, deadlineAt, now) }
			}
			l.reusedBinding = !manualTest && explicit == "" && prior != "" && prior == selected.id
			s.selectSIWCProxyExitsLocked(l, []string{rootKey, affinity, priorKey}, now)
			l.warmupExpired = func() { s.siwcWarmupExpired(a) }
			l.affinityTTL = affinityTTL
			// Overflow is request-local: do not bounce a live root binding between
			// siblings on every overlapping request. Response IDs still bind to
			// the registration which actually produced them in Completed.
			if spillover && prior != "" && prior != selected.id {
				affinity, rootKey, l.affinity = "", "", ""
			}
			p.bindLocked(affinity, selected.id, affinityTTL)
			l.bindProxyExitsLocked(affinity)
			if affinity != "" {
				binding := p.bindings[affinity]
				if binding.id == selected.id {
					l.affinityGeneration = binding.generation
					binding.active++
					p.bindings[affinity] = binding
				}
			}
			// Main requests publish their current registration independently of
			// model. Children may renew it, but cannot replace their parent's owner.
			if rootKey != "" && (!parentSession || parentBound) {
				if !parentSession {
					p.bindLocked(rootKey, selected.id, affinityTTL)
				}
				l.bindProxyExitsLocked(rootKey)
				if binding := p.bindings[rootKey]; binding.id == selected.id {
					l.rootAffinity, l.rootGeneration = rootKey, binding.generation
					binding.active++
					p.bindings[rootKey] = binding
				}
			}
			p.mu.Unlock()
			l.stop = context.AfterFunc(ctx, l.Release)
			l.onChange()
			if err := ctx.Err(); err != nil {
				l.Close()
				return nil, err
			}
			return l, nil
		}
		wait := p.changed
		possible := false
		for _, child := range p.agents {
			if child.selectable(now, manualTest) && child.supports(model) && (explicit == "" || child.id == explicit) && (spillover || !parentBound || child.id == prior) {
				possible = true
				break
			}
		}
		p.mu.Unlock()
		if intervalBlocked {
			return nil, ErrRequestInterval
		}
		if !possible {
			return nil, errors.New("no available SIWC agent for this model")
		}
		if immediate {
			return nil, ErrSIWCAgentBusy
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline:
			return nil, errors.New("SIWC agent queue timed out")
		case <-wait:
		}
	}
}
func (l *SIWCAgentLease) Phase(phase string) {
	if l == nil {
		return
	}
	l.pool.mu.Lock()
	if r := l.agent.requests[l.number]; r != nil {
		r.Phase = phase
		l.streaming.Store(phase == "streaming")
	}
	l.pool.mu.Unlock()
}
func (l *SIWCAgentLease) Completed(owner, responseID string) {
	if l == nil {
		return
	}
	l.pool.mu.Lock()
	if !l.released {
		l.success = true
	}
	l.renewAffinityLocked()
	// Standalone operations may complete without exposing a resumable response.
	if responseID != "" {
		key := siwcBindingKey(owner, "response", responseID)
		l.pool.bindLocked(key, l.agent.id)
		l.bindProxyExitsLocked(key)
	}
	l.pool.mu.Unlock()
}

// Only renew this lease's current binding; late completion of a replaced or
// disabled registration must never overwrite a newer registration's owner.
func (l *SIWCAgentLease) renewAffinityLocked() {
	if binding := l.pool.bindings[l.affinity]; l.affinity != "" && binding.id == l.agent.id && binding.generation == l.affinityGeneration {
		binding.until = time.Now().Add(max(siwcAgentBindingTTL, l.affinityTTL))
		l.pool.bindings[l.affinity] = binding
	}
	if binding := l.pool.bindings[l.rootAffinity]; l.rootAffinity != "" && binding.id == l.agent.id && binding.generation == l.rootGeneration {
		binding.until = time.Now().Add(max(siwcAgentBindingTTL, l.affinityTTL))
		l.pool.bindings[l.rootAffinity] = binding
	}
}
func (l *SIWCAgentLease) FirstContent() {
	if l == nil || l.streaming.Load() {
		return
	}
	l.pool.mu.Lock()
	if r := l.agent.requests[l.number]; r != nil && r.Phase != "streaming" {
		l.agent.lastFirstMS = time.Since(l.started).Milliseconds()
		r.Phase = "streaming"
		l.streaming.Store(true)
	}
	l.pool.mu.Unlock()
}

// IgnoreHealthOutcome excludes request and route denials from the child's
// rolling health sample. Cancellation can release the lease before the error
// observer runs, so undo that sample only while its bucket still exists.
func (l *SIWCAgentLease) IgnoreHealthOutcome() {
	if l == nil {
		return
	}
	l.pool.mu.Lock()
	defer l.pool.mu.Unlock()
	if l.ignoreHealth {
		return
	}
	l.ignoreHealth = true
	if l.released {
		bucket := &l.agent.buckets[l.outcomeMinute%5]
		if bucket.minute == l.outcomeMinute {
			bucket.requests--
			if l.success {
				bucket.successes--
			}
		}
	}
}

func (l *SIWCAgentLease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		l.pool.mu.Lock()
		l.agent.inflight--
		releaseSIWCProxyExit(l.agent.normalProxyInflight, l.proxyID)
		releaseSIWCProxyExit(l.agent.localProxyInflight, l.localProxyID)
		l.pool.total--
		l.renewAffinityLocked()
		if binding := l.pool.bindings[l.affinity]; l.affinity != "" && binding.id == l.agent.id && binding.generation == l.affinityGeneration {
			binding.active = max(0, binding.active-1)
			l.pool.bindings[l.affinity] = binding
		}
		if binding := l.pool.bindings[l.rootAffinity]; l.rootAffinity != "" && binding.id == l.agent.id && binding.generation == l.rootGeneration {
			binding.active = max(0, binding.active-1)
			l.pool.bindings[l.rootAffinity] = binding
		}
		delete(l.agent.requests, l.number)
		if !l.ignoreHealth {
			l.outcomeMinute = time.Now().Unix() / 60
			b := &l.agent.buckets[l.outcomeMinute%5]
			if b.minute != l.outcomeMinute {
				*b = siwcAgentBucket{minute: l.outcomeMinute}
			}
			b.requests++
			if l.success {
				b.successes++
			}
		}
		l.released = true
		confirmed := l.confirmUsageTrial != nil && l.success && !l.ignoreHealth &&
			!l.credentialFailure.Load() && !l.usageLimitFailure.Load()
		l.pool.signalLocked()
		l.pool.mu.Unlock()
		if confirmed {
			l.confirmUsageTrial()
		}
		l.onChange()
	})
}
func (l *SIWCAgentLease) Close() {
	if l == nil {
		return
	}
	if l.stop != nil {
		l.stop()
	}
	l.Release()
}

// BindCredentialRevision records the credential actually used on the wire.
// A request may have refreshed it after acquiring the slot.
func (l *SIWCAgentLease) BindCredentialRevision(revision int64) {
	if l != nil && revision > 0 {
		l.credentialRevision.Store(revision)
	}
}

// Handle only registration-scoped authentication failures. Late denials from
// an older credential must not disable its replacement or a sibling grant.
func (l *SIWCAgentLease) CredentialFailure(code string, status int) bool {
	if l == nil || (status != 401 && !siwcGrantInvalid(code)) {
		return false
	}
	l.credentialFailure.Store(true)
	l.pool.mu.Lock()
	revision := l.credentialRevision.Load()
	if l.agent.credential == nil || l.agent.credential.ReauthorizationRequired || l.agent.revision != revision {
		l.pool.mu.Unlock()
		return true
	}
	terminal := siwcGrantInvalid(code)
	if terminal {
		copy := *l.agent.credential
		copy.ReauthorizationRequired = true
		l.agent.credential = &copy
		l.agent.failure = "reauthorization_required"
	} else {
		if time.Now().Before(l.agent.cooldown) && l.agent.failure == "authentication_failed" {
			l.pool.mu.Unlock()
			return true
		}
		l.agent.failure = "authentication_failed"
		l.agent.cooldown = time.Now().Add(time.Minute)
	}
	l.pool.signalLocked()
	l.pool.mu.Unlock()
	l.onChange()
	if !terminal {
		time.AfterFunc(61*time.Second, l.onChange)
	} else if l.credentialDB != nil && code != "invalid_token" {
		// Ambiguous invalid_token retains V5's local isolation. Only a
		// definitive rejection survives restart. Never persist raw errors.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		changed, err := l.credentialDB.MarkSIWCRegistrationRejected(ctx, l.ParentAccountID, l.RegistrationID, revision)
		if err != nil {
			log.Printf("[账号 %d] 保存 SW 子授权状态失败: %v", l.ParentAccountID, err)
		}
		if changed {
			l.pool.mu.Lock()
			if l.agent.revision == revision {
				l.agent.revision++
			}
			l.pool.mu.Unlock()
		}
	}
	return true
}

func SIWCAgentCredentialRejected(ctx context.Context) bool {
	l := SIWCAgentFromContext(ctx)
	return l != nil && l.credentialFailure.Load()
}

func (a *Account) SIWCAgentSnapshots() ([]SIWCAgentSnapshot, int) {
	a.mu.RLock()
	p, paused, until := a.siwcAgents, a.siwcUsageLimitedLocked(time.Now()), a.CooldownUtil
	a.mu.RUnlock()
	if p == nil {
		return []SIWCAgentSnapshot{}, 0
	}
	parent := int(a.GetSIWCDefaultConcurrencyLimit())
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	var plan *siwcOrderedRoutes
	if store := a.proxyRouteStore.Load(); store != nil {
		plan = store.siwcRouteOrder.Load()
	}
	out := make([]SIWCAgentSnapshot, 0, len(p.agents))
	for _, child := range p.agents {
		status := "ready"
		switch {
		case !child.settings.Enabled:
			status = "disabled"
		case child.credential == nil || !child.credential.PlanUsageEnabled() || child.credential.ReauthorizationRequired:
			status = "reauthorization_required"
		case !child.credential.usableAt(now):
			status = "credential_expired"
		case now.Before(child.cooldown):
			status = "cooldown"
		case child.inflight >= child.limitAt(parent, now):
			status = "busy"
		}
		x := SIWCAgentSnapshot{Warmup: child.warming(now), WarmupPending: child.warmupPending, WarmupUntil: child.warmupUntil, ID: child.id, Revision: child.revision, SIWCAgentSettings: child.settings, Status: status, Inflight: child.inflight, Limit: child.limitAt(parent, now), CooldownUntil: child.cooldown, Failure: child.failure, LastFirstMS: child.lastFirstMS, Requests: []SIWCAgentRequest{}}
		// Project the owner's deadline without changing individual grants,
		// health, enabled switches, or later child-specific deadlines.
		if paused && (x.Status == "ready" || x.Status == "busy" || x.Status == "cooldown") && until.After(x.CooldownUntil) {
			x.Status, x.CooldownUntil = "cooldown", until
		}
		if line := plan.line(int(child.routeIndex.Load())); line != nil {
			x.orderedLine = line
			x.OrderedRoute = true
			x.RouteGroup = line.ID
			x.RouteLabel = line.Name
		} else if SIWCMultiRouteEnabled() {
			x.RouteGroup = siwcRouteGroup(int(child.routeIndex.Load()))
		}
		if child.credential != nil {
			x.ExpiresAt = child.credential.ExpiresAt
			x.RefreshRetryAfter = child.credential.RefreshRetryAfter
			x.RefreshAttemptedAt = child.credential.RefreshAttemptedAt
			x.RefreshEgress = child.credential.RefreshEgress
			x.RefreshError = child.credential.RefreshError
		}
		for _, r := range child.requests {
			if r.Phase == "waiting_ws" {
				x.WaitingWS++
			}
			if len(x.Requests) < 50 {
				x.Requests = append(x.Requests, *r)
			}
		}
		x.Requests5m, x.Successes5m = child.recentOutcomesLocked(now)
		out = append(out, x)
	}
	return out, p.waiters
}

// Uses the same five minute buckets for the admin view and recovery decisions.
// The caller holds the agent pool lock.
func (a *siwcAgent) recentOutcomesLocked(now time.Time) (requests, successes int) {
	minute := now.Unix() / 60
	for _, b := range a.buckets {
		if b.minute > minute-5 && b.minute <= minute {
			requests += b.requests
			successes += b.successes
		}
	}
	return
}

func (p *siwcAgentPool) expiry() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	var expiry time.Time
	for _, a := range p.agents {
		if a.credential != nil && !a.credential.ReauthorizationRequired && a.credential.RefreshToken != "" && (expiry.IsZero() || a.credential.ExpiresAt.Before(expiry)) {
			expiry = a.credential.ExpiresAt
		}
	}
	return expiry
}

func siwcGrantInvalid(code string) bool {
	switch code {
	case "reauthorization_required", "invalid_grant", "invalid_client", "unauthorized_client", "token_revoked", "token_invalidated", "invalid_token":
		return true
	}
	return false
}
func (p *siwcAgentPool) updateCredential(id string, v *SIWCCredentials, revision int64, err error) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range p.agents {
		if a.id == id {
			if v != nil && revision < a.revision {
				return false // A slower failed attempt cannot overwrite a newer refresh.
			}
			updated := v != nil && (revision > a.revision || a.credential == nil)
			failed := err != nil && !errors.Is(err, context.Canceled)
			if !updated && !failed {
				return false
			}
			// Failed refreshes also persist a newer revision with a retry time.
			// Publish that state; otherwise every request re-attempts the refresh.
			if updated {
				a.credential, a.revision = v, revision
				if err == nil && v.RefreshError == "" {
					a.failure, a.cooldown = "", time.Time{}
				}
			}
			if failed {
				a.failure = "refresh_unavailable"
				// Credential retry timing is independent of inference cooldown.
				// A still-valid AT may run; an expired one never becomes eligible
				// merely because this retry time elapses.
				if a.credential != nil && v == nil {
					copy := *a.credential
					copy.RefreshRetryAfter = time.Now().Add(credentialRefreshRetryInterval)
					copy.RefreshError = siwcRefreshDiagnostic(err, &copy, "")
					a.credential = &copy
				}
				var upstream *SIWCUpstreamError
				if a.credential != nil && errors.As(err, &upstream) && siwcGrantInvalid(upstream.Code) {
					a.failure = "reauthorization_required"
					copy := *a.credential
					copy.ReauthorizationRequired = true
					a.credential = &copy
				}
			}
			p.signalLocked()
			return true
		}
	}
	return false
}
func (p *siwcAgentPool) mergePool(other *siwcAgentPool) {
	if p == other {
		return
	}
	other.mu.Lock()
	primaryID := other.primaryID
	records := make([]database.SIWCAgentRecord, 0, len(other.agents))
	for _, a := range other.agents {
		fields, err := SIWCCredentialFields(a.credential)
		if err == nil {
			records = append(records, database.SIWCAgentRecord{Record: &database.SIWCRecord{ID: a.id, ClientID: a.credential.ClientID, Subject: a.credential.Subject, Revision: a.revision, Credentials: fields}, Settings: a.settings, Warmup: a.warmupStateLocked()})
		}
		a.stopWarmupTimerLocked()
	}
	other.mu.Unlock()
	p.merge(records, primaryID)
}
func (s *Store) refreshSIWCAgents(ctx context.Context, a *Account, force bool) error {
	p := a.siwcPool()
	if p == nil {
		_, _, err := s.SIWCAccountCredentials(ctx, a, force)
		return err
	}
	type target struct{ id, rejected string }
	var targets []target
	p.mu.Lock()
	for _, child := range p.agents {
		if child.deleting || child.credential == nil || child.credential.RefreshToken == "" ||
			(child.credential.ReauthorizationRequired && !manualCredentialRefresh(ctx)) ||
			(!force && (time.Now().Before(child.credential.RefreshRetryAfter) || time.Until(child.credential.ExpiresAt) >= siwcRefreshAhead)) {
			continue
		}
		rejected := ""
		if force {
			rejected = child.credential.AccessToken
		}
		targets = append(targets, target{child.id, rejected})
	}
	p.mu.Unlock()
	failures := make([]error, len(targets))
	var next atomic.Int64
	var workers sync.WaitGroup
	// A slow grant must not prevent siblings from refreshing before expiry.
	for i := 0; i < min(4, len(targets)); i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				index := int(next.Add(1) - 1)
				if index >= len(targets) {
					return
				}
				target := targets[index]
				if ctx.Err() != nil {
					failures[index] = ctx.Err()
					continue
				}
				refreshCtx, cancel := context.WithTimeout(context.WithValue(ctx, siwcBackgroundRefreshKey{}, true), 35*time.Second)
				if _, _, err := s.SIWCAccountCredentialsAfterRejection(WithSIWCRegistration(refreshCtx, target.id), a, target.rejected); err != nil {
					failures[index] = fmt.Errorf("SIWC %s: %w", target.id, err)
				}
				cancel()
			}
		}()
	}
	workers.Wait()
	return errors.Join(failures...)
}
