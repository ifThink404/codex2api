package proxy

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/codex2api/auth"
)

// Only validated request IDs, identity hashes, phases and counters are retained. Do not
// retain the request context, headers, body, raw session IDs or response IDs.
type siwcLeaseAudit struct {
	admissionOwner *siwcLeaseAudit                         // Immutable owner fence for WS-to-HTTP fallback.
	agent          atomic.Pointer[auth.SIWCAgentSelection] // Immutable selection, no credential material.
	requestID      string
	started        time.Time
	phase          atomic.Value // string
	connectionID   atomic.Value // gateway-generated string
	activity       atomic.Pointer[siwcSocketActivity]
	payloadWritten atomic.Bool
	identity       siwcQueueRequestIdentity
	cancellation   *siwcQueueCancellation
	terminal       atomic.Pointer[siwcQueueTerminal]
}

type siwcLeaseHolderDiagnostic struct {
	Agent          *auth.SIWCAgentSelection      `json:"agent,omitempty"`
	RequestID      string                        `json:"request_id,omitempty"`
	HeldMS         int64                         `json:"held_ms"`
	Phase          string                        `json:"phase"`
	ConnectionID   string                        `json:"connection_id,omitempty"`
	PayloadWritten bool                          `json:"payload_written"`
	Activity       *siwcSocketActivityDiagnostic `json:"activity,omitempty"`
	Request        *siwcQueueRequestIdentity     `json:"request,omitempty"`
	Downstream     siwcQueueCancelDiagnostic     `json:"downstream"`
	Terminal       *siwcQueueTerminal            `json:"terminal,omitempty"`
}

// Progress distinguishes a stopped holder from a draining but overloaded queue,
// and detects later arrivals admitted before this waiter. Counters are local to
// this short-lived gate; no unbounded per-request history is retained.
type siwcAdmissionProgressDiagnostic struct {
	UsersAtEntry         int    `json:"users_at_entry"`
	ArrivalsDuringWait   uint64 `json:"arrivals_during_wait"`
	GrantsDuringWait     uint64 `json:"grants_during_wait"`
	LaterArrivalAdmitted bool   `json:"later_arrival_admitted"`
}

type siwcConnectionQueueDiagnostic struct {
	BranchDecision        *siwcThreadBranchDiagnostic      `json:"branch_decision,omitempty"`
	SchedulerEngine       string                           `json:"scheduler_engine,omitempty"`
	AgentCapacityAtEntry  *auth.SIWCQueueCapacity          `json:"agent_capacity_at_entry,omitempty"`
	AgentCapacityAtResult *auth.SIWCQueueCapacity          `json:"agent_capacity_at_result,omitempty"`
	Progress              *siwcAdmissionProgressDiagnostic `json:"admission_progress,omitempty"`
	EvidenceVersion       int                              `json:"evidence_version,omitempty"`
	SurroundingOmitted    bool                             `json:"surrounding_diagnostics_omitted,omitempty"`
	LookupSource          string                           `json:"lookup_source,omitempty"`
	RequestedScopeKind    string                           `json:"requested_scope_kind,omitempty"`
	RequestedScopeHash    string                           `json:"requested_scope_hash,omitempty"`
	Request               *siwcQueueRequestIdentity        `json:"request,omitempty"`
	Result                string                           `json:"result"`
	WaitMS                int64                            `json:"wait_ms"`
	TimeoutMS             int64                            `json:"timeout_ms"`
	PoolKeyHash           string                           `json:"pool_key_hash"`
	ScopeKind             string                           `json:"scope_kind,omitempty"`
	ScopeHash             string                           `json:"scope_hash,omitempty"`
	AccountID             int64                            `json:"account_id"`
	ActiveRequests        int                              `json:"active_requests"`
	WaitingRequests       int                              `json:"waiting_requests"`
	InitialHolder         *siwcLeaseHolderDiagnostic       `json:"initial_holder,omitempty"`
	Holder                *siwcLeaseHolderDiagnostic       `json:"holder,omitempty"`
}

func (a *siwcLeaseAudit) snapshot(now time.Time) *siwcLeaseHolderDiagnostic {
	if a == nil {
		return nil
	}
	d := &siwcLeaseHolderDiagnostic{Agent: a.agent.Load(), RequestID: a.requestID, HeldMS: max(0, now.Sub(a.started).Milliseconds()), PayloadWritten: a.payloadWritten.Load(), Activity: a.activity.Load().snapshot(now)}
	d.Phase, _ = a.phase.Load().(string)
	d.ConnectionID, _ = a.connectionID.Load().(string)
	d.Request = &a.identity
	d.Downstream = a.cancellation.snapshot(now)
	d.Terminal = a.terminal.Load()
	return d
}

func (p *siwcConnection) setLeasePhase(phase string) {
	if a := p.leaseAudit.Load(); a != nil {
		a.phase.Store(phase)
	}
}

// HTTP can follow a released WS attempt while retaining the same admission.
// Only update this request's holder: cancellation may already have admitted
// another request into the gate. Pointer identity also works without trace IDs.
func siwcAdmissionLeaseAudit(ctx context.Context) *siwcLeaseAudit {
	admission, ok := ctx.Value(siwcAdmissionKey{}).(siwcAdmissionContext)
	if !ok || admission.gate == nil || admission.audit == nil {
		return nil
	}
	current := admission.gate.audit.Load()
	if current != nil && (current == admission.audit || current.admissionOwner == admission.audit) {
		return current
	}
	return nil
}

func setSIWCAdmissionPhase(ctx context.Context, phase string) {
	if audit := siwcAdmissionLeaseAudit(ctx); audit != nil {
		audit.phase.Store(phase)
	}
}

func recordSIWCAdmissionPayload(ctx context.Context) {
	if audit := siwcAdmissionLeaseAudit(ctx); audit != nil {
		audit.payloadWritten.Store(true)
		// Early HTTP responses can precede a late WroteRequest callback.
		// Do not overwrite a later delivery/refresh phase with that callback.
		if !audit.phase.CompareAndSwap("http_write", "upstream_read") {
			audit.phase.CompareAndSwap("http_connection", "upstream_read")
		}
	}
}

func recordSIWCAdmissionTerminal(ctx context.Context, kind string) {
	if audit := siwcAdmissionLeaseAudit(ctx); audit != nil {
		audit.terminal.CompareAndSwap(nil, &siwcQueueTerminal{Event: kind, AtUnixMS: time.Now().UnixMilli()})
	}
}

func (p *siwcConnection) recordLeaseSocket() {
	if a := p.leaseAudit.Load(); a != nil {
		a.connectionID.Store(p.diagnosticID)
		a.activity.Store(p.activity)
	}
}

func (p *siwcConnection) recordLeasePayload() {
	if a := p.leaseAudit.Load(); a != nil {
		a.payloadWritten.Store(true)
	}
}

func recordSIWCConnectionQueue(ctx context.Context, diag siwcConnectionQueueDiagnostic) {
	if a, _ := ctx.Value(siwcTimingKey{}).(*siwcTimingAudit); a != nil {
		a.mu.Lock()
		a.connectionQueue = &diag
		a.mu.Unlock()
	}
	siwcDiagnosticObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
		copy := siwcContinuationDiagnostic{Transport: "not_started", Result: "conversation_admission"}
		if d.SIWC != nil {
			copy = *d.SIWC
		}
		copy.ConnectionQueue = &diag
		d.SIWC = &copy
	})
}

func siwcConnectionQueueSnapshot(ctx context.Context) *siwcConnectionQueueDiagnostic {
	a, _ := ctx.Value(siwcTimingKey{}).(*siwcTimingAudit)
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.connectionQueue // Published snapshots are immutable.
}

// The service-error store has an 8 KiB upstream budget. Preserve delivery,
// continuation and queue evidence if unrelated diagnostics would discard the
// entire upstream object. No larger DB rows or normal-request work is added.
func serviceErrorTransportDiagnosticJSON(d *UpstreamTransportDiagnostic) string {
	encoded := transportDiagnosticJSON(d)
	if len(encoded) <= 8192 || d == nil {
		return encoded
	}
	compact := &UpstreamTransportDiagnostic{
		CompactionResult: d.CompactionResult,
		Transport:        d.Transport, EgressKind: d.EgressKind, SendPhase: d.SendPhase,
		UpstreamEndpoint: safeProxyEndpoint(d.UpstreamEndpoint),
		ProxyID:          d.ProxyID, ProxyPool: d.ProxyPool, ProxyName: d.ProxyName,
		ProxyEndpoint: safeProxyEndpoint(d.ProxyEndpoint), TCPPeer: d.TCPPeer,
		PublicEgressIPStatus: d.PublicEgressIPStatus, ConnectionState: d.ConnectionState,
		PoolKeyHash: d.PoolKeyHash,
		ErrorSource: d.ErrorSource, ErrorStage: d.ErrorStage,
		ErrorCode: safeDiagnosticToken(d.ErrorCode), ErrorType: safeDiagnosticToken(d.ErrorType), HTTPStatus: d.HTTPStatus, EventStatus: d.EventStatus,
		AccountID: d.AccountID, UpstreamRequestID: d.UpstreamRequestID, CloseCode: d.CloseCode,
		StreamDelivery:        d.StreamDelivery,
		ConnectionAcquisition: d.ConnectionAcquisition,
		ConnectionID:          d.ConnectionID, ConnectionReused: d.ConnectionReused, ConnectionAgeMillis: d.ConnectionAgeMillis,
		ContinuationMode: d.ContinuationMode, ContinuationResult: d.ContinuationResult,
		ReplayBlocked: d.ReplayBlocked, ReplayDecision: d.ReplayDecision,
		FailureCategory: d.FailureCategory, FailureEvidence: d.FailureEvidence,
		LostConnection: d.LostConnection,
	}
	if d.SIWC != nil {
		compact.SIWC = &siwcContinuationDiagnostic{
			Result: d.SIWC.Result, Transport: d.SIWC.Transport, PreviousResponseHash: d.SIWC.PreviousResponseHash,
			HistoryLookup: d.SIWC.HistoryLookup, HistorySource: d.SIWC.HistorySource, HistoryCache: d.SIWC.HistoryCache,
		}
		if d.SIWC.ConnectionQueue != nil && d.SIWC.ConnectionQueue.Result == "timeout" {
			queue := *d.SIWC.ConnectionQueue
			queue.SurroundingOmitted = true
			compact.SIWC.ConnectionQueue = &queue
		}
	}
	encoded = transportDiagnosticJSON(compact)
	if len(encoded) > 8192 && d.CompactionResult != nil {
		// Keep the bounded reason even when unrelated delivery diagnostics
		// alone would exceed the database budget for the whole payload.
		return transportDiagnosticJSON(&UpstreamTransportDiagnostic{
			CompactionResult: d.CompactionResult, ErrorSource: d.ErrorSource,
			ErrorStage: d.ErrorStage, Transport: d.Transport, SendPhase: d.SendPhase,
		})
	}
	return encoded
}
