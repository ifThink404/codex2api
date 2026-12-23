package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/auth"
)

// Serialize explicit conversations before taking a child execution slot. Entries
// exist only while a request owns or waits for them. Native holders keep an
// immutable body view for lazy comparison, released with the admission.
type siwcAdmission struct {
	slot                 chan struct{}
	stopped              chan struct{}
	users                int    // protected by executor.mu
	arrivals             uint64 // counters below also protected by executor.mu
	grants               uint64
	latestGrantedArrival uint64
	audit                atomic.Pointer[siwcLeaseAudit]
	fingerprint          atomic.Pointer[siwcBodyFingerprint]
}
type siwcAdmissionKey struct{}
type siwcAdmissionMaxWaitKey struct{}
type siwcAdmissionContext struct {
	gate  *siwcAdmission
	audit *siwcLeaseAudit
}

func (e *siwcExecutor) acquireAdmission(ctx context.Context, a *auth.Account, owner, session string, body []byte) (context.Context, func(), error) {
	return e.acquireAdmissionWithEnvelope(ctx, a, owner, session, body, nil)
}

func (e *siwcExecutor) acquireAdmissionWithEnvelope(ctx context.Context, a *auth.Account, owner, session string, body []byte, incoming *siwcInboundEnvelope) (context.Context, func(), error) {
	noop := func() {}
	// A prepared lease is single-use. Nested operations or a later retry must
	// never borrow a closed lease from the preceding execution's context.
	ctx = context.WithValue(ctx, siwcClaimedAgentKey{}, (*auth.SIWCAgentLease)(nil))
	if prepared, _ := ctx.Value(siwcSelectedAdmissionKey{}).(*siwcSelectedAdmission); prepared != nil && prepared.claimed.CompareAndSwap(false, true) {
		if ctx.Err() != nil {
			prepared.release()
			return ctx, noop, ctx.Err()
		}
		if prepared.executor != e || prepared.account != a || prepared.model != incoming.value(body, "model") {
			prepared.release()
			return ctx, noop, &Error{HTTPStatus: 503, Type: ErrorTypeServerError, Code: "session_capacity_busy", Message: "会话排队后的账号或模型发生变化，请重新发起请求"}
		}
		return context.WithValue(ctx, siwcClaimedAgentKey{}, auth.SIWCAgentFromContext(ctx)), prepared.release, nil
	}
	if e.store == nil || a == nil {
		return ctx, noop, nil
	}
	a.Mu().RLock()
	httpOnly := a.SIWCTransport == "http"
	a.Mu().RUnlock()
	// Standalone search is always HTTP and has no continuation contract.
	// It still acquires an account/child slot in execute, but must not wait
	// behind a conversation whose model may itself be waiting for this search.
	if httpOnly || isSIWCStandaloneSearch(ctx) {
		return ctx, noop, nil
	}
	routingSession := session // Child affinity is the root, not the transport leaf.
	scope := "session"
	identity := siwcQueueRequestIdentity{RequestType: "unknown"}
	if b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); b != nil {
		scope, identity = b.transportScopeKind, b.queueIdentity
	}
	previous := incoming.value(body, "previous_response_id")
	identity.PreviousResponseHash = siwcQueueIDHash(previous)
	session = siwcTransportSession(ctx, session)
	// Heuristic affinity is not a conversation identity; retain its independent
	// overflow sockets instead of serializing unrelated users behind a prefix.
	if siwcOpportunisticScope(scope) && previous == "" {
		return ctx, noop, nil
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return ctx, noop, errors.New("SIWC executor is closed")
	}
	if previous != "" {
		if p := e.connections[e.responseConnections[siwcReferenceKey(owner, a.ID(), previous)]]; p != nil &&
			!((siwcThreadScope(scope) || siwcThreadScope(p.transportScopeKind)) && p.transportSession != session) {
			session = p.transportSession
		}
	}
	if session == "" {
		e.mu.Unlock()
		return ctx, noop, nil
	}
	encoded, _ := json.Marshal([]interface{}{owner, a.ID(), session, incoming.value(body, "model"), siwcChatRequest(ctx)})
	key := hashRiskIdentity(string(encoded))
	if e.admissions == nil {
		e.admissions = make(map[string]*siwcAdmission)
	}
	gate := e.admissions[key]
	if gate == nil {
		gate = &siwcAdmission{slot: make(chan struct{}, 1), stopped: make(chan struct{})}
		gate.slot <- struct{}{}
		e.admissions[key] = gate
	}
	gate.users++
	gate.arrivals++
	arrival := gate.arrivals
	initialUsers, initialGrants := gate.users, gate.grants
	contended := gate.users > 1
	e.mu.Unlock()
	started := time.Now()
	initial := gate.audit.Load().snapshot(started)
	var branchDecision *siwcThreadBranchDiagnostic
	var capacityAtEntry *auth.SIWCQueueCapacity
	if contended {
		capacityAtEntry = a.SIWCQueueCapacitySnapshot(ctx, owner, routingSession, previous, incoming.value(body, "model"))
		// Throughput-first mode does not hash/scan the whole transcript just to
		// wait behind another request. Preserve explicit idempotency ordering.
		sameIdempotency := identity.IdempotencyHash != "" && (initial == nil || initial.Request == nil || identity.IdempotencyHash == initial.Request.IdempotencyHash)
		if auth.SIWCCapacitySpillover(ctx) && !sameIdempotency && previous == "" {
			branchDecision = &siwcThreadBranchDiagnostic{Allowed: true, Reason: "capacity_priority"}
			ctx = context.WithValue(ctx, siwcLossyContinuationKey{}, true)
		} else {
			branchDecision = siwcThreadBranchDecision(ctx, body, initial, gate.fingerprint.Load())
		}
		ctx = context.WithValue(ctx, siwcThreadBranchDecisionKey{}, branchDecision)
	}
	limit := time.Duration(CurrentRuntimeSettings().SIWCTransportQueueTimeoutSeconds) * time.Second
	if maxWait, ok := ctx.Value(siwcAdmissionMaxWaitKey{}).(time.Duration); ok && maxWait >= 0 && maxWait < limit {
		limit = maxWait
	}
	waitCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	record := func(result string) {
		if !contended {
			return
		}
		e.mu.Lock()
		users := gate.users
		progress := &siwcAdmissionProgressDiagnostic{
			UsersAtEntry: initialUsers, ArrivalsDuringWait: gate.arrivals - arrival,
			GrantsDuringWait:     gate.grants - initialGrants,
			LaterArrivalAdmitted: gate.latestGrantedArrival > arrival,
		}
		e.mu.Unlock()
		recordSIWCConnectionQueue(ctx, siwcConnectionQueueDiagnostic{
			BranchDecision:        branchDecision,
			SchedulerEngine:       e.store.SchedulerEngine(),
			AgentCapacityAtEntry:  capacityAtEntry,
			AgentCapacityAtResult: a.SIWCQueueCapacitySnapshot(ctx, owner, routingSession, previous, incoming.value(body, "model")),
			EvidenceVersion:       2, Progress: progress, LookupSource: "conversation_admission", RequestedScopeKind: scope,
			RequestedScopeHash: hashRiskIdentity(session), Request: &identity, Result: result,
			WaitMS: time.Since(started).Milliseconds(), TimeoutMS: limit.Milliseconds(), PoolKeyHash: key,
			ScopeKind: scope, ScopeHash: hashRiskIdentity(session), AccountID: a.ID(),
			ActiveRequests: users, WaitingRequests: max(0, users-1), InitialHolder: initial,
			Holder: gate.audit.Load().snapshot(time.Now()),
		})
	}
	drop := func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		gate.users--
		if gate.users == 0 {
			delete(e.admissions, key)
		}
	}
	if branchDecision != nil && branchDecision.Allowed && ctx.Err() == nil {
		record("independent_full_input")
		drop()
		// Preserve account/agent and cache affinity. The socket pool allocates
		// an overflow lease under its own lock, subject to existing limits.
		return context.WithValue(ctx, siwcThreadBranchKey{}, true), noop, nil
	}
	acquired := false
	select {
	case <-gate.slot:
		acquired = true
	default:
		if park, _ := ctx.Value(siwcAdmissionWaitHookKey{}).(func()); park != nil {
			park()
		}
	}
	if !acquired {
		select {
		case <-waitCtx.Done():
			result := "timeout"
			if ctx.Err() != nil {
				result = "request_canceled"
			}
			record(result)
			drop()
			if ctx.Err() != nil {
				return ctx, noop, ctx.Err()
			}
			return ctx, noop, recordSIWCSessionBusy(ctx)
		case <-gate.stopped:
			record("connection_closed")
			drop()
			return ctx, noop, errors.New("SIWC executor is closed")
		case <-gate.slot:
		}
	}
	var once sync.Once
	var fingerprint *siwcBodyFingerprint
	release := func() {
		once.Do(func() {
			fingerprint.clear()
			gate.fingerprint.CompareAndSwap(fingerprint, nil)
			gate.audit.Store(nil)
			gate.slot <- struct{}{}
			drop()
		})
	}
	select {
	case <-gate.stopped:
		record("connection_closed")
		release()
		return ctx, noop, errors.New("SIWC executor is closed")
	default:
	}
	if waitCtx.Err() != nil {
		record("timeout")
		release()
		if ctx.Err() != nil {
			return ctx, noop, ctx.Err()
		}
		return ctx, noop, recordSIWCSessionBusy(ctx)
	}
	record("acquired")
	e.mu.Lock()
	gate.grants++
	if arrival > gate.latestGrantedArrival {
		gate.latestGrantedArrival = arrival
	}
	e.mu.Unlock()
	audit := &siwcLeaseAudit{requestID: snapshotUpstreamTrace(ctx).RequestID, started: time.Now(), identity: identity}
	if b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); b != nil && b.nativeThread && scope == "thread" && previous == "" {
		fingerprint = &siwcBodyFingerprint{requestID: audit.requestID, body: siwcAdmissionInputBody(ctx, body)}
		gate.fingerprint.Store(fingerprint)
	}
	audit.phase.Store("agent_admission")
	gate.audit.Store(audit)
	stop := context.AfterFunc(ctx, release)
	return context.WithValue(ctx, siwcAdmissionKey{}, siwcAdmissionContext{gate: gate, audit: audit}), func() { stop(); release() }, nil
}
