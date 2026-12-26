package proxy

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const siwcResponsesURL = auth.SIWCResource + "/responses"
const siwcSearchFirstHTTP = "web_search_first_http"

var errSIWCSearchHTTP = errors.New("retry native search over HTTP")
var errSIWCRecoveryNeedsHTTP = siwcInvalid("SIWC 续接历史过大，请使用自动或 HTTP 传输恢复")

type siwcRequestBinding struct {
	localSummary, hasCompactionHistory   bool
	chatCacheScope                       string
	egressRetried, modelWriteStarted     atomic.Bool
	unknownSessionState                  atomic.Pointer[siwcUnknownRequestState]
	supplementedSession                  bool // Captured before outbound identity generation, independent of request classification.
	fastForward                          bool
	executor                             *siwcExecutor
	owner, session                       string
	transportSession, transportScopeKind string
	clientSession, clientThread          string
	completed                            func(context.Context, *auth.Account, string, string)
	stream                               bool
	chat                                 bool
	nativeSearchResponses                bool
	offeredNativeSearch                  atomic.Bool
	nativeThread                         bool
	supplementedSessionHTTP              bool
	stableSpecToDev0                     bool
	stableSpecMode                       string
	leadFixedUserMode                    string
	leadFixedUserWSMode                  string
	clientKind                           string
	apiKeyID                             int64
	cacheSeed                            string
	promptKeyProvided                    bool
	rootlessContinuation                 bool
	cacheBatchExcluded                   bool
	accountID                            atomic.Int64
	queueTimedOut                        atomic.Bool
	queueIdentity                        siwcQueueRequestIdentity
	observedActualServiceTier            atomic.Pointer[string]
	echoServiceTier                      atomic.Pointer[string]
	promptRewriteApplied                 atomic.Bool
}

func (b *siwcRequestBinding) recordObservedActualServiceTier(rawTier string) {
	if b == nil {
		return
	}
	if rawTier != "" || b.observedActualServiceTier.Load() == nil {
		tierCopy := rawTier
		b.observedActualServiceTier.Store(&tierCopy)
	}
}

func siwcActualServiceTierOr(ctx context.Context, account *auth.Account, fallback string) string {
	if account != nil && account.IsSIWC() {
		if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
			if observed := binding.observedActualServiceTier.Load(); observed != nil {
				return *observed
			}
		}
	}
	return fallback
}

type siwcBindingKey struct{}
type siwcAccountTestKey struct{}
type siwcAttemptStateKey struct{}
type siwcAttemptState struct {
	taskEvidence        *swTaskEvidence
	importedTaskHistory bool
	sentToken           string
	searchRecovery      siwcSearchRecovery
	directSearch        *siwcSearchRefreshProof
}

// Only a 401 needs comparison on token refresh. Avoid retaining or hashing
// successful full-history requests.
type siwcSearchRefreshProof struct {
	credentialOwner string
	bodyHash        [sha256.Size]byte
	migrated        bool
	cleaned         bool
}
type siwcResponseInfoKey struct{}

// SIWCResponseInfo describes the upstream, not the local WS-to-SSE adapter.
// Keep it in the response context so internal diagnostics never become headers
// visible to API callers.
type SIWCResponseInfo struct {
	// The WS adapter may infer an HTTP status from the error name and
	// unwrap the original event. Keep upstream quota evidence separately.
	terminalEvent       bool
	terminalQuota429    bool
	HandshakeHeaders    *ResponseHeaderPreview `json:"-"`
	Transport           string                 `json:"transport"`
	Endpoint            string                 `json:"endpoint"`
	HTTPStatus          int                    `json:"http_status"`
	projectedCompaction bool
	persistent          bool
	edgeWASMWSRejection bool
	recoveryUnavailable bool
	recovery            *siwcRejectedHandshake
}

type siwcRequestError struct {
	cause error
	info  SIWCResponseInfo
}

func (e *siwcRequestError) Error() string { return e.cause.Error() }
func (e *siwcRequestError) Unwrap() error { return e.cause }
func SIWCErrorDiagnostic(err error) *SIWCResponseInfo {
	var failure *siwcRequestError
	if errors.As(err, &failure) {
		return &failure.info
	}
	return nil
}

func SIWCResponseDiagnostic(resp *http.Response) *SIWCResponseInfo {
	if resp == nil || resp.Request == nil {
		return nil
	}
	info, _ := resp.Request.Context().Value(siwcResponseInfoKey{}).(*SIWCResponseInfo)
	return info
}

func attachSIWCResponseDiagnostic(resp *http.Response, transport, endpoint string, status int, handshake ...*ResponseHeaderPreview) *SIWCResponseInfo {
	if resp == nil {
		return nil
	}
	req := resp.Request
	if req == nil {
		req = &http.Request{}
	}
	info := &SIWCResponseInfo{Transport: transport, Endpoint: endpoint, HTTPStatus: status}
	if len(handshake) > 0 {
		info.HandshakeHeaders = handshake[0]
	}
	resp.Request = req.WithContext(context.WithValue(req.Context(), siwcResponseInfoKey{}, info))
	return info
}

// An admin test uses HTTP to retain structured upstream rejection details,
// with an isolated executor and no production session binding or setting edit.
func ExecuteSIWCAccountTest(ctx context.Context, store *auth.Store, account *auth.Account, body []byte, proxy string) (*http.Response, error) {
	ctx = auth.WithSIWCManualTest(ctx)
	ctx = context.WithValue(ctx, siwcAccountTestKey{}, true)
	return executeSIWCIsolatedProbe(ctx, store, account, body, proxy)
}

// Maintenance may only use SIWC. Keep normal parent/agent dispatch gates;
// unlike a deliberate manual test, it cannot use disabled authorizations.
func ExecuteSIWCMaintenanceProbe(ctx context.Context, store *auth.Store, account *auth.Account, body []byte, proxy string) (*http.Response, error) {
	if account == nil || !account.IsSIWC() || !account.UsesSIWCInference() {
		return nil, ErrNoAvailableAccount()
	}
	return executeSIWCIsolatedProbe(ctx, store, account, body, proxy)
}

func executeSIWCIsolatedProbe(ctx context.Context, store *auth.Store, account *auth.Account, body []byte, proxy string) (*http.Response, error) {
	e := newSIWCExecutor(store)
	binding := &siwcRequestBinding{executor: e, owner: "siwc-admin-test:" + NewUpstreamSessionUUID(), stream: true}
	ctx = context.WithValue(ctx, siwcBindingKey{}, binding)
	resp, err := ExecuteSIWCRequest(ctx, account, body, proxy)
	if err != nil || resp == nil {
		e.close()
		return resp, err
	}
	resp.Body = &siwcCancelBody{ReadCloser: resp.Body, cancel: e.close}
	return resp, nil
}

type siwcConnection struct {
	responseRefs                       map[string]struct{} // Protected by executor.mu.
	reuseGroup                         string
	idleReusable                       bool
	reusePrev, reuseNext               *siwcConnection
	reclaimPrev, reclaimNext           *siwcConnection
	reclaimClass                       uint8 // One-based while linked. Protected by executor.mu.
	unknownSessionID                   string
	registrationID                     string
	connected                          atomic.Bool
	socketRevision                     int64         // Read and written while holding the connection lease.
	completedRequests                  atomic.Uint64 // Successful requests on this physical socket.
	pendingReadBytes                   atomic.Int64
	key, owner, credentialOwner, route string
	transportSession                   string
	transportScopeKind                 string
	historySession                     string // Logical input owner, protected by the request lease.
	convergedBorrow                    bool   // Current lease borrowed another logical input's socket.
	cacheRoute                         siwcHTTPRoute
	chat                               bool
	userAgent                          string
	handshakeIdentity                  *OutboundHeaderDiagnostic // Immutable, redacted snapshot shared by turns on this socket.
	handshakeSessionID                 string                    // Diagnostics only, protected by the socket lease.
	handshakePooled                    bool
	accountID                          int64
	lease                              chan struct{}
	leaseAudit                         atomic.Pointer[siwcLeaseAudit]
	conn                               *ws.Conn
	socketReader                       *siwcSocketReader
	activity                           *siwcSocketActivity
	retired                            *siwcRetiredConnectionDiagnostic
	lastCompletedAt                    time.Time
	connectedAt                        time.Time
	diagnosticID                       string
	handshakeHeaders                   *ResponseHeaderPreview
	failedHandshake                    bool // Protected by the request lease until the last borrower releases it.
	searchReceipts                     siwcSearchReceipts
	lastID                             string
	lastPromptKey, lastPromptOwner     string
	flatToolsHash                      string
	restoreSearchAfterCompaction       bool // Accessed under the socket lease.
	hashes                             [][32]byte
	evidence                           []siwcItemEvidence
	completedEdge                      atomic.Pointer[siwcCompletedEdge]
	releasedCh                         chan struct{} // Guarded by executor.mu; closed when active drops to 0.
	active                             int
	httpFallback                       bool // Guarded by executor.mu; retire after the final waiter releases.
	timer                              *time.Timer
	idleSince                          time.Time
	connectionOrigin                   string
	replacedConnectionAgeMS            int64
	replacedConnectionCloseCode        int
	lifetime                           context.Context
	stop                               context.CancelFunc
}

// This pool is separate from the ChatGPT/Codex backend pool. Its credentials,
// origin, connection-local previous IDs and owner namespace never cross routes.
type siwcExecutor struct {
	checkpointHints    siwcCheckpointHints
	summaryHints       siwcSummaryHints
	replayHints        scopedPromptHints[swReplayPrompt]
	batchHints         scopedPromptHints[swBatchHint]
	taskCopies         swTaskMemory
	searchLimits       siwcSearchLimits
	idleReuse          siwcIdleWSIndex
	idleByPriority     [3]siwcIdleQueue
	nextUnknownSession func(context.Context, string, int, ...string) (database.SIWCUnknownSession, error)

	streamIdleTimeout    time.Duration // zero uses the production wire-silence limit
	streamDataTimeout    time.Duration // zero uses the longer data-silence limit
	admissions           map[string]*siwcAdmission
	diagnosticID         string
	store                *auth.Store
	mu                   sync.Mutex
	connections          map[string]*siwcConnection
	responseConnections  map[string]string
	responseBindingNodes map[string]*list.Element
	responseBindingOrder list.List
	httpAffinity         siwcHTTPAffinity
	endpoint             string // fixed in production; tests use a local mock server
	credentials          func(context.Context, *auth.Account, string) (*auth.SIWCCredentials, int64, error)
	client               func(string) (*http.Client, error)
	transports           siwcTransportPools
	edgeWSCooldown       siwcEdgeWSCooldown
	recoveryWaiters      map[string]*siwcRecoveryNotice // protected by mu
	recoveryWaitCount    atomic.Int32
	recoveryStopped      chan struct{} // created on first wait, closed on executor shutdown
	routing              siwcRoutingCounters
	closed               bool
	maxPayload           int // Optional byte override for protocol tests; production reads runtime settings.
	recentReclaims       map[string]siwcConnectionReclaim
	reclaimOrder         list.List
	idleReclaims         uint64
	capacityReclaims     uint64
	closedReclaims       uint64
	unreusedReclaims     uint64
}

func newSIWCExecutor(store *auth.Store) *siwcExecutor {
	e := &siwcExecutor{
		store: store, endpoint: siwcResponsesURL, diagnosticID: NewUpstreamSessionUUID(),
		connections: make(map[string]*siwcConnection), responseConnections: make(map[string]string),
		edgeWSCooldown: newSIWCEdgeWSCooldown(),
	}
	if store != nil {
		e.credentials = store.SIWCAccountCredentialsAfterRejection
		e.nextUnknownSession = store.NextSIWCUnknownSession
	}
	return e
}

// Snapshot once per request so changing the threshold never retires a live
// connection or changes the decision halfway through an attempt.
func (e *siwcExecutor) wsPayloadLimit() int {
	if e.maxPayload > 0 {
		return e.maxPayload
	}
	return database.NormalizeSIWCWSMaxPayloadMiB(currentRuntimeSettings().SIWCWSMaxPayloadMiB) << 20
}

func (h *Handler) siwcExecutor() *siwcExecutor {
	h.siwcOnce.Do(func() {
		h.siwcRuntime = newSIWCExecutor(h.store)

		h.siwcRuntime.httpAffinity.backend = h.cache
		siwcPerformanceRuntime.Store(h.siwcRuntime)
	})
	return h.siwcRuntime
}

type siwcEchoServiceTierKey struct{}

type siwcEchoServiceTierDecision struct {
	tier              string // an empty, decided echo preserves the upstream value (including absence)
	observeActual     bool   // record tiers across frames without modifying the response
	forceWirePriority bool   // only for direct calls that skipped prepareSIWCAttemptTier
}

func withSIWCEchoServiceTierValue(ctx context.Context, echoTier string) context.Context {
	return withSIWCEchoServiceTierDecision(ctx, siwcEchoServiceTierDecision{tier: echoTier})
}

func withSIWCEchoServiceTier(ctx context.Context, body []byte) context.Context {
	if _, decided := ctx.Value(siwcEchoServiceTierKey{}).(siwcEchoServiceTierDecision); decided {
		return ctx
	}
	if isPlusServiceTierIdentity(PayloadRuleIdentityFromContext(ctx)) {
		return withSIWCEchoServiceTierDecision(ctx, siwcEchoServiceTierDecision{observeActual: true, forceWirePriority: true})
	}
	model := gjson.GetBytes(body, "model").String()
	tier := strings.ToLower(strings.TrimSpace(gjson.GetBytes(body, "service_tier").String()))
	if isGPT63AstraModel(model) {
		if tier == "" {
			tier = strings.ToLower(strings.TrimSpace(gjson.GetBytes(body, "serviceTier").String()))
		}
		if isUFServiceTierIdentity(PayloadRuleIdentityFromContext(ctx)) {
			return withSIWCEchoServiceTierDecision(ctx, siwcEchoServiceTierDecision{tier: "priority", forceWirePriority: true})
		}
		if isAstraFastTier(tier) {
			return withSIWCEchoServiceTierDecision(ctx, siwcEchoServiceTierDecision{observeActual: true, forceWirePriority: true})
		}
	}
	if isUFSolPriorityModel(model) && isUFServiceTierIdentity(PayloadRuleIdentityFromContext(ctx)) {
		return withSIWCEchoServiceTierDecision(ctx, siwcEchoServiceTierDecision{tier: "priority", forceWirePriority: true})
	}
	switch tier {
	case "ultrafast":
		return withSIWCEchoServiceTierValue(ctx, "ultrafast")
	case "priority", "fast":
		return withSIWCEchoServiceTierValue(ctx, "priority")
	default:
		if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
			binding.setEchoServiceTier(siwcEchoServiceTierDecision{})
		}
		return ctx
	}
}

func ExecuteSIWCRequest(ctx context.Context, account *auth.Account, body []byte, proxy string) (*http.Response, error) {
	slot, _ := ctx.Value(siwcTierViewKey{}).(*siwcTierSlot)
	addPriority := slot != nil && sameSIWCForwardBuffer(slot.addPriorityFor, body)
	incoming := readSIWCInboundEnvelope(ctx, body)
	if err := checkSIWCRequestEncryptedHistory(ctx, body, incoming); err != nil {
		return nil, err
	}
	if !codexRouteMeetsRequirement(ctx, "siwc") {
		return nil, codexRouteUnavailable(requiredCodexRoute(ctx))
	}
	binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if binding == nil || binding.executor == nil || binding.owner == "" {
		return nil, ErrInternalError("SIWC 请求缺少鉴权作用域", nil)
	}
	if pool, ok := sharedCacheSessionAccountPool(ctx, binding.executor.store, account); ok {
		ctx = withSharedCacheSessionPool(ctx, pool)
	}
	if binding.fastForward && !siwcFastForward(ctx) {
		ctx = context.WithValue(ctx, siwcForwardKey{}, &siwcForwardState{})
	}
	binding.observedActualServiceTier.Store(nil)
	binding.promptRewriteApplied.Store(false)
	ctx = withSIWCEchoServiceTier(ctx, body)
	if decision, ok := ctx.Value(siwcEchoServiceTierKey{}).(siwcEchoServiceTierDecision); ok && decision.forceWirePriority {
		if gjson.GetBytes(body, "service_tier").String() != "priority" {
			var err error
			body, err = sjson.SetBytes(body, "service_tier", "priority")
			if err != nil {
				return nil, err
			}
		}
		if gjson.GetBytes(body, "serviceTier").Exists() {
			var err error
			body, err = sjson.DeleteBytes(body, "serviceTier")
			if err != nil {
				return nil, err
			}
		}
	}
	cacheSeed := binding.outboundCacheSeed(ctx)
	if cacheSeed != "" {
		if incoming.matches(body) && !incoming.compaction && incoming.fields["prompt_cache_key"] == nil && incoming.fields["previous_response_id"] == nil {
			// The cache key is consumed only during account scoping. Inject
			// it into that private map instead of copying the full request.
			ctx = context.WithValue(ctx, siwcPendingCacheSeed{}, cacheSeed)
		} else if key := gjson.GetBytes(body, "prompt_cache_key"); !key.Exists() || key.Type == gjson.Null || key.Type == gjson.String && key.String() == "" {
			var err error
			body, err = sjson.SetBytes(body, "prompt_cache_key", cacheSeed)
			if err != nil {
				return nil, err
			}
		}
	}
	if incoming != nil && !incoming.matches(body) {
		incoming = readSIWCInboundEnvelope(ctx, body)
	}
	if addPriority {
		// Ordinary requests materialize the tier with their account-scoped
		// wire. Earlier serializers (compaction and migration) still need it
		// explicitly, as do rewrites or missing syntactic views.
		if incoming.matches(body) && !incoming.compaction && !siwcLossyMigration(ctx) {
			incoming.addPriority = true
		} else {
			var err error
			body, err = sjson.SetBytes(body, "service_tier", "priority")
			if err != nil {
				return nil, err
			}
			incoming = readSIWCInboundEnvelope(ctx, body)
		}
	}
	resp, err := binding.executor.executeWithEnvelope(ctx, account, body, proxy, binding.owner, binding.session, incoming)
	if resp != nil {
		resp.Header = rawRelayResponseHeaders(resp.Header)
	}
	if err != nil || resp == nil || resp.StatusCode != http.StatusOK || binding.stream || gjson.GetBytes(body, "stream").Bool() {
		return resp, err
	}
	return aggregateSIWCResponse(resp)
}

func siwcReferenceKey(owner string, accountID int64, id string) string {
	return fmt.Sprintf("%s/%d/%s", owner, accountID, id)
}

func (e *siwcExecutor) acquire(ctx context.Context, account *auth.Account, v *auth.SIWCCredentials, owner, session, model, proxy, previous string) (*siwcConnection, func(), error) {
	return e.acquireWithTransportPolicy(ctx, account, v, owner, session, model, proxy, previous, siwcAcquisitionPolicy{})
}

type siwcCompletedEdge struct {
	firstHash [32]byte
	lastHash  [32]byte
	items     int
}

func (p *siwcConnection) storeCompletedEdge(hashes [][32]byte) {
	if p == nil {
		return
	}
	if len(hashes) == 0 {
		p.completedEdge.Store(nil)
		return
	}
	p.completedEdge.Store(&siwcCompletedEdge{firstHash: hashes[0], lastHash: hashes[len(hashes)-1], items: len(hashes)})
}

func (p *siwcConnection) matchesCompletedConversation(input []json.RawMessage) bool {
	if p == nil || len(input) == 0 {
		return false
	}
	edge := p.completedEdge.Load()
	if edge == nil || edge.items <= 0 || len(input) < edge.items {
		return false
	}
	return sha256.Sum256(input[0]) == edge.firstHash && sha256.Sum256(input[edge.items-1]) == edge.lastHash
}

func (e *siwcExecutor) notifySocketReleasedLocked(p *siwcConnection) {
	if p.releasedCh != nil {
		close(p.releasedCh)
		p.releasedCh = make(chan struct{})
	}
}

func siwcSameSocketBusyWait() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("CODEX_SIWC_WS_BUSY_WAIT_MS")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms >= 0 && ms <= 5_000 {
			return time.Duration(ms) * time.Millisecond
		}
	}
	return min(500*time.Millisecond, max(50*time.Millisecond, currentDispatchWaitMax()/4))
}

func waitSIWCSameSocketRelease(ctx context.Context, p *siwcConnection, released <-chan struct{}) {
	limit := siwcSameSocketBusyWait()
	if limit <= 0 {
		return
	}
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-released:
	case <-p.lifetime.Done():
	case <-ctx.Done():
	case <-timer.C:
	}
}

type siwcAcquisitionPolicy struct {
	recovery           *siwcRejectedHandshake
	capacityHTTP       bool
	missingHistoryHTTP bool
	edgeCooldownHTTP   bool
	convergedFullInput bool
	continuationInput  []json.RawMessage
}

func (e *siwcExecutor) acquireWithTransportPolicy(ctx context.Context, account *auth.Account, v *auth.SIWCCredentials, owner, session, model, proxy, previous string, policy siwcAcquisitionPolicy) (*siwcConnection, func(), error) {
	if admission, ok := ctx.Value(siwcAdmissionKey{}).(siwcAdmissionContext); ok {
		admission.audit.phase.Store("connection_acquisition")
	}
	requestID := snapshotUpstreamTrace(ctx).RequestID
	branchDecision, _ := ctx.Value(siwcThreadBranchDecisionKey{}).(*siwcThreadBranchDiagnostic)
	scopeKind := ""
	requestIdentity := siwcQueueRequestIdentity{RequestType: "unknown"}
	routingSession := session
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		scopeKind = binding.transportScopeKind
		requestIdentity = binding.queueIdentity
		routingSession = binding.session
	}
	requestIdentity.PreviousResponseHash = siwcQueueIDHash(previous)
	var lookupSource string
	requestedScopeKind, requestedSession := scopeKind, session
	unknown := siwcUnknownSessionFrom(ctx)
	unknownSessionID := ""
	if unknown != nil {
		unknownSessionID = unknown.SessionID
	}
	// Sharing an outbound batch ID permits reusing an idle transport, not a
	// conversation. Explicit threads and ID-only continuations stay isolated.
	convergedReuse := policy.convergedFullInput && unknownSessionID != "" && previous == "" && !siwcThreadScope(scopeKind)
	var retired siwcDetachedConnections
	defer func() { retired.close() }()
	userAgent := siwcUserAgent()
	accountID, credentialOwner, chat := account.ID(), v.OwnerID(), siwcChatRequest(ctx)
	// A full replay can reuse a socket even when a delta is ineligible.
	// Partition both the direct and previous-ID lookup by the verified token
	// in a merged pool, independently of hint eligibility or batch rotation.
	var tokenScope string
	routeParts := []any{owner, accountID, credentialOwner, model, proxy, userAgent}
	if r := siwcHTTPRouteFrom(ctx); r != nil && r.PromptOwnerV1 != "" {
		b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
		if mergedBatchPrincipal(b, r) {
			tokenScope = r.PromptOwnerV1
			routeParts = append(routeParts, "sw_token", tokenScope)
		}
	}
	routeJSON, _ := json.Marshal(routeParts)
	route := hashRiskIdentity(string(routeJSON))
	branch, _ := ctx.Value(siwcThreadBranchKey{}).(bool)
	if branch && siwcMayRestartHistory(ctx) {
		previous = ""
	}
	// Key material is immutable for the request. Hashing it under the shared
	// pool lock serializes independently arriving sessions during a cold burst.
	var sessionKey, keyedSession string
	buildSessionKey := func() {
		keyedSession = requestedSession
		if keyedSession == "" {
			keyedSession = NewUpstreamSessionUUID()
		}
		parts := []any{owner, accountID, credentialOwner, keyedSession, model, proxy, userAgent}
		if tokenScope != "" {
			parts = append(parts, "sw_token", tokenScope)
		}
		if unknownSessionID != "" {
			parts = append(parts, "unknown_session", unknownSessionID)
		}
		if chat {
			parts = append(parts, "chat_completions")
			if r := siwcHTTPRouteFrom(ctx); r != nil && r.chatPrefix != "" && unknownSessionID == "" {
				parts = append(parts, r.chatPrefix)
			}
		}
		encoded, _ := json.Marshal(parts)
		sessionKey = hashRiskIdentity(string(encoded))
	}
	var referenceKey string
	if previous == "" {
		buildSessionKey()
	} else {
		referenceKey = siwcReferenceKey(owner, accountID, previous)
	}
	var p *siwcConnection
	var key, logicalSession, reuseGroup string
	checkedCooldown, allowWS := false, true
	waitedForBusySocket, busySocketTimedOut := false, false
	e.mu.Lock()
	for {
		if e.closed {
			e.mu.Unlock()
			return nil, nil, errors.New("SIWC executor is closed")
		}
		key, reuseGroup, lookupSource = "", "", "transport_session"
		if previous != "" {
			key = e.responseConnections[referenceKey]
		}
		// Preserve response-ID priority for metadata-poor SDK clients. A known
		// child/fork must still use its own socket when replaying a parent's ID.
		if prior := e.connections[key]; prior == nil || prior.route != route || prior.chat != chat || ((siwcThreadScope(scopeKind) || siwcThreadScope(prior.transportScopeKind)) && prior.transportSession != session) {
			key = ""
		}
		if prior := e.connections[key]; prior != nil && unknownSessionID != "" && prior.unknownSessionID != unknownSessionID {
			key = ""
		}
		if key != "" {
			lookupSource = "previous_response_id"
		}
		if key == "" {
			if sessionKey == "" {
				// A continuation may get a live binding while its fallback key is built.
				e.mu.Unlock()
				buildSessionKey()
				e.mu.Lock()
				continue
			}
			session, key = keyedSession, sessionKey
		}
		p = e.connections[key]
		logicalSession = session
		if policy.recovery != nil {
			// A rejected request may resume only on the matching, already accepted
			// socket. Never allocate an overflow socket or reserve HTTP here.
			if p == nil || p.key != policy.recovery.poolKey || !p.connected.Load() {
				e.mu.Unlock()
				return nil, nil, errSIWCRecoverySocketGone
			}
			break
		}
		if previous == "" && (siwcOpportunisticScope(scopeKind) || branch || convergedReuse) {
			reuseGroup = scopeKind + ":" + key
			if convergedReuse {
				// route already isolates caller, account, grant, model, egress and
				// user agent. Keep Chat and the configured convergence batch apart.
				reuseGroup = fmt.Sprintf("converged:%s:%s:%t", route, unknownSessionID, chat)
			}
			if p == nil || p.active > 0 || !p.connected.Load() {
				if idle := e.takeIdleReusableLocked(reuseGroup); idle != nil {
					p, key = idle, idle.key
					lookupSource = "idle_compatible_connection"
					if convergedReuse {
						lookupSource = "idle_converged_connection"
					}
				}
			}
		}
		overflow := p != nil && p.active > 0 && (siwcOpportunisticScope(scopeKind) || branch || convergedReuse) && previous == ""
		if overflow && !branch && !waitedForBusySocket && p.matchesCompletedConversation(policy.continuationInput) {
			waitedForBusySocket = true
			waitCh := p.releasedCh
			e.mu.Unlock()
			before := time.Now()
			waitSIWCSameSocketRelease(ctx, p, waitCh)
			e.mu.Lock()
			if time.Since(before) >= siwcSameSocketBusyWait() {
				busySocketTimedOut = true
			}
			continue
		}
		if (p == nil || overflow) && policy.edgeCooldownHTTP && !checkedCooldown && e.edgeWSCooldown.hasEntries.Load() && e.edgeWSCooldown.tracksDenial(siwcEdgeWSKey(accountID, proxy)) {
			// The cooldown lock is independent of both pool locks. Recheck all
			// live socket indexes after the decision before reserving either pool.
			e.mu.Unlock()
			allowWS = !e.edgeWSCooldown.inspect(siwcEdgeWSKey(accountID, proxy), false).cooling
			checkedCooldown = true
			e.mu.Lock()
			continue
		}
		if overflow {
			// Cache-only affinity or a validated complete native-thread input may
			// use another socket. Reserve it under the pool lock; idle reuse and
			// explicit continuations retain their existing behavior.
			session = "siwc-overflow:" + NewUpstreamSessionUUID()
			key = hashRiskIdentity(key + "\x00" + session)
			scopeKind += "_overflow"
			if branch {
				lookupSource = "thread_full_input_branch"
			}
			if cacheRoute := siwcHTTPRouteFrom(ctx); cacheRoute != nil {
				cacheRoute.Key = hashRiskIdentity(cacheRoute.Key + "\x00" + session)
			}
			p = nil
		}
		break
	}
	if p == nil {
		if !allowWS {
			if reserved := e.reserveHTTP(proxy, siwcEdgeCooldownHTTP); reserved != nil {
				e.mu.Unlock()
				return nil, nil, reserved
			}
		}
		limit := siwcWSConnectionLimit()
		// Auto/full-input requests can use pooled HTTP without retiring a
		// different conversation. Existing sockets and explicit continuations
		// keep the same acquisition/queue semantics, including owner checks.
		if (policy.capacityHTTP && previous == "" || policy.missingHistoryHTTP) && len(e.connections) >= limit {
			if reserved := e.reserveHTTP(proxy, siwcPoolCapacityHTTP); reserved != nil {
				e.mu.Unlock()
				return nil, nil, reserved
			}
		}
		for len(e.connections) >= limit {
			victim := e.reclaimOldestIdleLocked()
			if victim == nil {
				e.mu.Unlock()
				return nil, nil, errors.New("SIWC connection pool is busy")
			}
			retired.add(victim)
		}
		lifetime, stop := context.WithCancel(context.Background())
		p = &siwcConnection{unknownSessionID: unknownSessionID, key: key, owner: owner, accountID: accountID, credentialOwner: credentialOwner, route: route, transportSession: session, transportScopeKind: scopeKind, historySession: logicalSession, chat: chat, userAgent: userAgent, lease: make(chan struct{}, 1), releasedCh: make(chan struct{}), lifetime: lifetime, stop: stop}
		p.reuseGroup = reuseGroup
		if cacheRoute := siwcHTTPRouteFrom(ctx); cacheRoute != nil {
			p.cacheRoute = *cacheRoute
		}
		p.connectionOrigin = "new_session"
		if busySocketTimedOut {
			p.connectionOrigin = "socket_busy_timeout"
		} else if reclaimed, ok := e.takeReclaimLocked(key); ok {
			p.connectionOrigin = reclaimed.reason
			p.replacedConnectionAgeMS = reclaimed.ageMS
			p.replacedConnectionCloseCode = reclaimed.closeCode
			p.retired = reclaimed.connection
		}
		if l := auth.SIWCAgentFromContext(ctx); l != nil {
			p.registrationID = l.RegistrationID
		}
		p.lease <- struct{}{}
		e.connections[key] = p
	}
	e.removeIdleReusableLocked(p)
	e.unlinkIdleVictim(p)
	if previous != "" && strings.HasPrefix(p.reuseGroup, "converged:") {
		// Once a client continues a response explicitly, preserve its live
		// history even if the separate history cache later misses.
		p.reuseGroup = ""
	}
	p.active++
	contended := p.active > 1
	// A previous-response lookup may recover a live socket after its full
	// history was evicted. Retain the session actually used in that handshake.
	if cacheRoute := siwcHTTPRouteFrom(ctx); cacheRoute != nil {
		if convergedReuse {
			// A borrowed socket must not move this request's HTTP fallback or
			// cache affinity into the preceding logical conversation.
			p.cacheRoute = *cacheRoute
		} else if !(previous != "" && p.unknownSessionID != "") && p.cacheRoute.Key != "" {
			// A continuation on a borrowed converged socket is checked after
			// acquiring its lease, when lastID is safe to inspect.
			cacheRoute.Key = p.cacheRoute.Key
			if cacheRoute.SessionID == "" {
				cacheRoute.SessionID, cacheRoute.ThreadID = p.cacheRoute.SessionID, p.cacheRoute.ThreadID
			}
		}
	}
	p.idleSince = time.Time{}
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	e.mu.Unlock()
	retired.close()
	retired = nil
	waitStarted := time.Now()
	initialHolder := p.leaseAudit.Load().snapshot(waitStarted)
	var capacityAtEntry *auth.SIWCQueueCapacity
	if contended {
		capacityAtEntry = account.SIWCQueueCapacitySnapshot(ctx, owner, routingSession, previous, model)
	}
	waitLimit := time.Duration(currentRuntimeSettings().SIWCTransportQueueTimeoutSeconds) * time.Second
	recordQueue := func(result string) {
		now := time.Now()
		holder := p.leaseAudit.Load().snapshot(now)
		e.mu.Lock()
		active := p.active
		e.mu.Unlock()
		waiting := active
		if holder != nil || result == "acquired" {
			waiting = max(0, waiting-1)
		}
		diagnostic := siwcConnectionQueueDiagnostic{
			BranchDecision: branchDecision,
			Result:         result, WaitMS: max(0, now.Sub(waitStarted).Milliseconds()), TimeoutMS: waitLimit.Milliseconds(),
			PoolKeyHash: p.key, ScopeKind: p.transportScopeKind, ScopeHash: hashRiskIdentity(p.transportSession), AccountID: p.accountID,
			ActiveRequests: active, WaitingRequests: waiting, InitialHolder: initialHolder, Holder: holder,
		}
		if lookupSource == "idle_converged_connection" {
			// Reuse diagnostics must stay cheap: no child-capacity scan for an
			// uncontended idle socket.
			diagnostic.LookupSource = lookupSource
			diagnostic.RequestedScopeKind, diagnostic.RequestedScopeHash = requestedScopeKind, hashRiskIdentity(requestedSession)
		}
		if contended || branch {
			diagnostic.EvidenceVersion = 2
			if e.store != nil {
				diagnostic.SchedulerEngine = e.store.SchedulerEngine()
			}
			diagnostic.AgentCapacityAtEntry = capacityAtEntry
			diagnostic.AgentCapacityAtResult = account.SIWCQueueCapacitySnapshot(ctx, owner, routingSession, previous, model)
			identityCopy := requestIdentity
			diagnostic.Request = &identityCopy
			diagnostic.LookupSource = lookupSource
			diagnostic.RequestedScopeKind, diagnostic.RequestedScopeHash = requestedScopeKind, hashRiskIdentity(requestedSession)
		}
		recordSIWCConnectionQueue(ctx, diagnostic)
	}
	releaseCount := func() {
		var retired siwcDetachedConnections
		e.mu.Lock()
		defer func() { e.mu.Unlock(); retired.close() }()
		p.active--
		if p.active == 0 {
			e.notifySocketReleasedLocked(p)
			if e.closed || p.httpFallback {
				retired.add(e.removeLocked(p))
				return
			}
			// The close notification may have arrived while this lease was
			// active; finish cleanup now that no request or waiter owns it.
			if p.socketReader != nil && !p.connected.Load() {
				select {
				case <-p.socketReader.done:
					// The reader and control writer have already exited, so the
					// following diagnostic/reset cannot wait on network activity.
				default:
					return // Its close callback will remove the now-idle entry.
				}
				p.retireClosedWebsocket()
				e.closedReclaims++
				retired.add(e.removeLocked(p, p.connectionOrigin))
				return
			}
			// A failed or redirected cold dial can leave an empty slot. Release
			// it now so other conversations can still acquire a socket.
			canceledFirst := p.connectionOrigin == "request_canceled" && p.retired != nil && p.retired.CompletedRequests == 0
			if (p.failedHandshake || canceledFirst) && p.socketReader == nil && p.conn == nil && !p.connected.Load() &&
				p.lastID == "" && len(p.responseRefs) == 0 && len(p.hashes) == 0 && len(p.evidence) == 0 {
				if p.retired != nil {
					retired.add(e.removeLocked(p, p.connectionOrigin))
				} else {
					retired.add(e.removeLocked(p))
				}
				return
			}
			p.idleSince = time.Now()
			e.linkIdleVictim(p)
			retired = append(retired, e.trimIdleConnectionsLocked(siwcWSConnectionLimit())...)
			if e.connections[p.key] == p {
				e.addIdleReusableLocked(p)
				retired.add(e.scheduleIdleLocked(p))
			}
		}
	}
	// HTTP transport queue limits do not cover a busy conversation lease.
	// Bound this queue independently of the (potentially long) inference.
	waitCtx, stopWait := context.WithTimeout(ctx, waitLimit)
	defer stopWait()
	select {
	case <-waitCtx.Done():
		if ctx.Err() != nil {
			recordQueue("request_canceled")
		} else {
			recordQueue("timeout")
		}
		releaseCount()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, recordSIWCSessionBusy(ctx)
	case <-p.lifetime.Done():
		recordQueue("connection_closed")
		releaseCount()
		return nil, nil, p.lifetime.Err()
	case <-p.lease:
	}
	if ctx.Err() != nil {
		recordQueue("request_canceled")
	} else if waitCtx.Err() != nil {
		recordQueue("timeout")
	} else {
		recordQueue("acquired")
	}
	cancellation, _ := ctx.Value(siwcQueueCancellationKey{}).(*siwcQueueCancellation)
	leaseAudit := &siwcLeaseAudit{requestID: requestID, started: time.Now(), identity: requestIdentity, cancellation: cancellation}
	if lease := auth.SIWCAgentFromContext(ctx); lease != nil {
		selection := lease.SIWCAgentSelection
		selection.Label = "" // Do not copy administrator free text into evidence.
		leaseAudit.agent.Store(&selection)
	}
	leaseAudit.phase.Store("preparing")
	admission, hasAdmission := ctx.Value(siwcAdmissionKey{}).(siwcAdmissionContext)
	if hasAdmission {
		leaseAudit.admissionOwner = admission.audit
	}
	p.leaseAudit.Store(leaseAudit)
	if hasAdmission {
		admission.gate.audit.CompareAndSwap(admission.audit, leaseAudit)
	}
	var once sync.Once
	release := func() {
		once.Do(func() { p.leaseAudit.CompareAndSwap(leaseAudit, nil); p.lease <- struct{}{}; releaseCount() })
	}
	if err := ctx.Err(); err != nil {
		release()
		return nil, nil, err
	}
	if waitCtx.Err() != nil {
		release()
		return nil, nil, recordSIWCSessionBusy(ctx)
	}
	// Check after waiting for the lease: queued requests may cross the age
	// threshold while an earlier inference is still using this connection.
	p.rotateIfOverAge()
	p.retireClosedWebsocket()
	p.convergedBorrow = false
	convergedContinuation := previous != "" && p.unknownSessionID != ""
	if convergedContinuation {
		if cacheRoute := siwcHTTPRouteFrom(ctx); cacheRoute != nil {
			e.mu.Lock()
			if p.lastID == previous && p.cacheRoute.Key != "" {
				cacheRoute.Key = p.cacheRoute.Key
				if cacheRoute.SessionID == "" {
					cacheRoute.SessionID, cacheRoute.ThreadID = p.cacheRoute.SessionID, p.cacheRoute.ThreadID
				}
			} else {
				// An older response was restored from its own cache metadata;
				// do not replace its HTTP affinity with the socket's last user.
				p.cacheRoute = *cacheRoute
			}
			e.mu.Unlock()
		}
	}
	if p.historySession != logicalSession && (convergedReuse || convergedContinuation && p.lastID != previous) {
		// Full independent input starts a new response on the same socket.
		// Never infer previous_response_id or omit tools using another input's
		// cached prefix. This clears only small connection-local metadata.
		p.searchReceipts = siwcSearchReceipts{}
		p.lastID, p.lastPromptKey, p.lastPromptOwner, p.flatToolsHash, p.hashes, p.evidence = "", "", "", "", nil, nil
		p.convergedBorrow = convergedReuse && p.conn != nil
	}
	if (convergedReuse || convergedContinuation) && p.historySession != logicalSession {
		p.historySession = strings.Clone(logicalSession)
	}
	return p, release, nil
}

func (e *siwcExecutor) removeLocked(p *siwcConnection, reason ...string) *siwcConnection {
	e.removeIdleReusableLocked(p)
	e.unlinkIdleVictim(p)
	if len(reason) > 0 {
		p.recordRetirement(reason[0], nil)
		e.recordReclaimLocked(p.key, reason[0])
		reclaimed := e.recentReclaims[p.key]
		reclaimed.ageMS = max(p.connectionAge().Milliseconds(), p.replacedConnectionAgeMS)
		reclaimed.closeCode = p.replacedConnectionCloseCode
		reclaimed.connection = p.retired
		e.recentReclaims[p.key] = reclaimed
	}
	p.stop()
	if p.timer != nil {
		p.timer.Stop()
	}
	for ref := range p.responseRefs {
		e.removeResponseBindingLocked(ref)
	}
	if len(e.responseBindingNodes) != len(e.responseConnections) {
		for ref, key := range e.responseConnections {
			if key == p.key {
				e.removeResponseBindingLocked(ref)
			}
		}
	}
	delete(e.connections, p.key)
	return p // The caller closes/joins it only after releasing e.mu.
}

// CloseSWConnections retires the shared executor after both HTTP and upgraded
// handlers have drained. A late acquisition sees the executor's closed state.
func (h *Handler) CloseSWConnections() {
	h.siwcExecutor().close()
}

func (e *siwcExecutor) close() {
	e.taskCopies.close()
	defer e.transports.close()
	var retired siwcDetachedConnections
	e.mu.Lock()
	defer func() { e.mu.Unlock(); retired.close() }()
	if !e.closed && e.recoveryStopped != nil {
		close(e.recoveryStopped)
	}
	e.closed = true
	for _, admission := range e.admissions {
		select {
		case <-admission.stopped:
		default:
			close(admission.stopped)
		}
	}
	for _, p := range e.connections {
		p.stop()
		if p.active == 0 {
			retired.add(e.removeLocked(p))
		}
	}
}

func (e *siwcExecutor) executeWithTokenRetry(ctx context.Context, a *auth.Account, body []byte, proxy, owner, session string, incoming *siwcInboundEnvelope) (*http.Response, error) {
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		binding.queueTimedOut.Store(false)
	}
	var state siwcAttemptState
	ctx = context.WithValue(ctx, siwcAttemptStateKey{}, &state)
	resp, err := e.executeAttempt(ctx, a, body, proxy, owner, session, incoming)
	if err != nil || resp == nil || resp.StatusCode != http.StatusUnauthorized || siwcHandshakeRecovery(ctx) != nil {
		return resp, err
	}
	// Only an explicit expired-token rejection is refreshable. Eligibility,
	// missing-scope and revoked grants are not transport failures.
	b, readErr := io.ReadAll(io.LimitReader(resp.Body, upstreamErrorBodyReadMaxBytes))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(b))
	if readErr != nil || !gjson.ValidBytes(b) || isHardStopUpstreamPolicy(b) || isMissingScopeUnauthorized(b) {
		return resp, nil
	}
	code := gjson.GetBytes(b, "error.code").String()
	if code != "token_expired" && code != "expired_token" && !strings.Contains(strings.ToLower(gjson.GetBytes(b, "error.message").String()), "token has expired") {
		return resp, nil
	}
	setSIWCAdmissionPhase(ctx, "credentials")
	if fresh, _, refreshErr := e.credentials(ctx, a, state.sentToken); refreshErr != nil || fresh == nil || fresh.AccessToken == "" || fresh.AccessToken == state.sentToken {
		return resp, nil
	}
	return e.executeAttempt(ctx, a, body, proxy, owner, session, readSIWCInboundEnvelope(ctx, body))
}

func (e *siwcExecutor) executeAttempt(ctx context.Context, a *auth.Account, body []byte, proxy, owner, session string, incoming *siwcInboundEnvelope) (response *http.Response, requestErr error) {
	maxPayload := e.wsPayloadLimit()
	if a == nil || !a.IsSIWC() || e.credentials == nil {
		return nil, ErrNoAvailableAccount()
	}
	if _, pinned := auth.SIWCAgentProxyRoutesFromContext(ctx); !pinned {
		proxy = ModelRequestProxyURL(proxy, a)
	}
	_, mode, enabled, _ := a.SIWCConfig()
	configuredMode := mode
	probe, _ := ctx.Value(siwcAccountTestKey{}).(bool)
	recovery := siwcHandshakeRecovery(ctx)
	if recovery != nil {
		if recovery.executor != e || recovery.account != a || proxy != recovery.proxy || mode == "http" || !enabled || probe || isSIWCStandaloneSearch(ctx) || forbiddenRetryDisabled(http.StatusForbidden) {
			return recovery.denied(), nil
		}
		mode = "ws"
	}
	if probe || isSIWCStandaloneSearch(ctx) {
		// Manual tests need the HTTP error body instead of a reasonless WS
		// close. Neither tests nor standalone search may reuse inference sockets.
		mode = "http"
	}
	// SIWC transport is account-scoped, independent of the native Codex WS
	// switches. Auto tries WS until this conversation first falls back to HTTP;
	// later requests retain HTTP even if the payload becomes smaller.
	if !enabled && !probe {
		return nil, siwcInvalid("此账号的 SIWC 路径已关闭")
	}
	ctx = withSIWCTiming(ensureTransportTrace(ctx))
	recordSIWCTransport(ctx, siwcContinuationDiagnostic{Result: "preparing", Transport: "not_started", ConfiguredTransport: configuredMode, WSMaxPayloadBytes: maxPayload})
	credentialStarted := time.Now()
	setSIWCAdmissionPhase(ctx, "credentials")
	v, revision, err := e.credentials(ctx, a, "")
	siwcRecordDuration(ctx, "credentials", credentialStarted)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		code, message := "siwc_refresh_unavailable", "SIWC 凭据暂时无法刷新，请稍后重试"
		var upstream *auth.SIWCUpstreamError
		if errors.As(err, &upstream) && (upstream.Code == "reauthorization_required" || upstream.Code == "invalid_grant" || upstream.Code == "invalid_client" || upstream.Code == "unauthorized_client") {
			code, message = "siwc_reauthorization_required", "此 SIWC 账号需要管理员重新授权"
		}
		return nil, &Error{HTTPStatus: 503, Type: ErrorTypeServerError, Code: code, Message: message, Cause: err}
	}
	auth.SIWCAgentFromContext(ctx).BindCredentialRevision(revision)
	setSIWCAdmissionPhase(ctx, "preparing")
	if !v.PlanUsageEnabled() {
		return nil, &Error{HTTPStatus: 403, Type: ErrorTypeInvalidRequest, Code: "siwc_plan_usage_not_granted", Message: "此授权未允许使用 ChatGPT 订阅额度"}
	}
	credentialOwner := v.OwnerID()
	if window, ok := ctx.Value(siwcWindowOwnerKey{}).(siwcWindowOwner); ok && (a.ID() != window.AccountID || credentialOwner != window.Credential) {
		return nil, siwcInvalid("压缩上下文的原始授权已更改，请携带完整历史。")
	}
	if recovery != nil && (revision != recovery.revision || credentialOwner != recovery.credentialOwner) {
		return recovery.denied(), nil
	}
	ctx = siwcPrivacyContext(ctx, credentialOwner)
	defer func() {
		if response != nil {
			response.Header = siwcResponseHeaders(ctx, a, response.Header, response.StatusCode >= 200 && response.StatusCode < 300)
			// Streaming sources own trailers; never expose their late metadata.
			response.Trailer = nil
		}
	}()
	var searchRefresh *siwcNativeSearchRecovery
	var directRefresh *siwcSearchRefreshProof
	if state, _ := ctx.Value(siwcAttemptStateKey{}).(*siwcAttemptState); state != nil {
		state.sentToken = v.AccessToken
		state.taskEvidence = nil
		state.importedTaskHistory = false
		directRefresh = state.directSearch
		if directRefresh != nil && directRefresh.credentialOwner != credentialOwner {
			return siwcUnverifiedSearchContinuation()
		}
		searchRefresh = state.searchRecovery.Native
		if searchRefresh != nil {
			if credentialOwner != searchRefresh.credentialOwner {
				return siwcUnverifiedSearchContinuation()
			}
			// Keep the logical request's transport without setting conversation affinity.
			if searchRefresh.TransportRetry == "http" {
				mode = "http"
			}
		}
	}
	model := incoming.value(body, "model")
	ctx = withSIWCHTTPRoute(ctx, a, v, owner, session, model)
	tryLiveSocket := mode != "http"
	if auth.SIWCCapacitySpillover(ctx) {
		migrated := siwcAgentChanged(ctx)
		if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
			prior := binding.accountID.Load()
			migrated = migrated || (prior != 0 && prior != a.ID())
		}
		if migrated {
			tryLiveSocket = false
			ctx = context.WithValue(ctx, siwcLossyContinuationKey{}, true)
		}
	}
	historyStarted := time.Now()
	branch, _ := ctx.Value(siwcThreadBranchKey{}).(bool)
	historyFacts := siwcHistoryRequestFacts{
		tryLiveSocket: tryLiveSocket && !branch, deferEncoding: bool(responseParserFor(ctx)), incoming: incoming,
		inspectSearch: mode == "auto" && isNativeSearchResponses(ctx),
	}
	full, input, restored, changed, dropped, historyErr := siwcExpandHistory(ctx, owner, body, a.ID(), v.OwnerID(), &historyFacts)
	siwcRecordDuration(ctx, "history", historyStarted)
	if state, _ := ctx.Value(siwcAttemptStateKey{}).(*siwcAttemptState); state != nil {
		state.importedTaskHistory = historyFacts.previousID != ""
	}
	if len(historyFacts.unverifiedTaskIDs) > 0 {
		ctx = context.WithValue(ctx, swUnverifiedTaskIDsKey{}, historyFacts.unverifiedTaskIDs)
	}
	// An ordinary continuation may restart from the readable suffix. The
	// user already requested lossless replay for this recovered search.
	if searchRefresh != nil && directRefresh == nil && (historyErr != nil || changed || dropped != 0 || (historyFacts.previousID != "" && !restored)) {
		return siwcUnverifiedSearchContinuation()
	}
	if directRefresh != nil && (historyErr != nil || (historyFacts.previousID != "" && !restored)) {
		return siwcUnverifiedSearchContinuation()
	}
	if historyErr != nil && input == nil {
		return nil, historyErr
	}
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		prior := binding.accountID.Swap(a.ID())
		// The first attempt already swapped the binding. Repeat that same
		// portable-history preparation when verifying an expired token retry.
		migrated := (prior != 0 && prior != a.ID()) || siwcAgentChanged(ctx) || (directRefresh != nil && directRefresh.migrated)
		// A full portable input on a shared route may retain its own cache hints.
		// Without the explicit preservation policy a switch must scrub the
		// prior registration even when no previous_response_id was supplied.
		if migrated && !changed && historyErr == nil &&
			(historyFacts.previousID != "" || historyFacts.conversation || !preserveEncryptedItems(ctx) || (directRefresh != nil && directRefresh.migrated)) {
			if searchRefresh != nil && directRefresh == nil {
				return siwcUnverifiedSearchContinuation()
			}
			changed = true
			full, input, dropped, err = prepareSIWCPortableHistory(ctx, full, input, historyFacts.expanded)
			historyFacts.expanded = nil
			if err != nil {
				return nil, err
			}
		}
	}
	previousID := historyFacts.previousID
	if changed && historyErr == nil {
		body = full // WS encoding must also use the cleaned request envelope.
		previousID = ""
	}
	// A fallback preview cannot authorize ciphertext for a SW registration.
	// Apply it after the existing cache lookup: that cache can prove tokens for
	// this exact caller/account/grant, without new storage reads or probes.
	fallback := relaxedAccountFallbackFromContext(ctx)
	fallbackCleanup := fallback != nil && fallback.Cleanup != nil && (fallback.Cleanup.EncryptedContext != nil || len(fallback.Cleanup.Removed) > 0)
	if !changed && historyErr == nil && (siwcLossyMigration(ctx) || fallbackCleanup || (directRefresh != nil && directRefresh.cleaned)) {
		if searchRefresh != nil && directRefresh == nil {
			return siwcUnverifiedSearchContinuation()
		}
		var cleanup *database.SessionContextCleanup
		preserve := fallback != nil && fallback.preserveInput
		full, _, cleanup, err = cleanSessionRestartContextWithRecovery(nil, historyFacts.fullBody(full), siwcMigrationTokenVerifier(ctx, owner, a.ID(), credentialOwner, historyFacts.ownedHistory), sessionRestartOptions{preserveInput: preserve, keepCipher: preserveEncryptedItems(ctx)})
		historyFacts.expanded = nil
		if err != nil {
			return nil, err
		}
		input, err = siwcInputItems(full)
		if err != nil {
			return nil, err
		}
		body = full
		previousID = ""
		cleanup.Phase = "outbound"
		if fallback != nil {
			fallback.Cleanup = cleanup
		}
		if epoch := outboundEpochFromContext(ctx); epoch != nil && epoch.diagnostic != nil {
			epoch.diagnostic.ContextCleanup = cleanup
		}
		UpstreamTransportObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
			if d.SIWC == nil {
				d.SIWC = &siwcContinuationDiagnostic{}
			}
			d.SIWC.ContextCleanup = cleanup
		})
	}
	if route := siwcHTTPRouteFrom(ctx); route != nil && (changed || dropped != 0 || previousID == "") {
		route.PromptKeyV1, route.inheritPrompt = "", false
	}
	modelConfigured := a.SIWCModelConfigured(model)
	if probe {
		modelConfigured = a.SIWCTestModelConfigured(model)
	}
	if !modelConfigured {
		return nil, siwcInvalid("此 SIWC 账号未配置或未获准使用所选模型")
	}
	diag := siwcContinuationDiagnostic{ConfiguredTransport: configuredMode, WSMaxPayloadBytes: maxPayload, CredentialRevision: revision, AuthorizationProfile: v.Profile(), PlanUsageGranted: v.PlanUsageEnabled(), InputItems: len(input), FullBytes: len(full), HistoryRestored: restored, AccountChanged: changed, OpaqueItemsDropped: dropped, Result: "full_history", ClientPreviousID: historyFacts.previousID != ""}
	if expanded := historyFacts.expanded; expanded != nil {
		diag.FullBytes = expanded.wireSize()
	}
	UpstreamTransportObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
		if d.SIWC != nil {
			diag.HistoryLookup, diag.HistorySource = d.SIWC.HistoryLookup, d.SIWC.HistorySource
			diag.PreviousResponseHash = d.SIWC.PreviousResponseHash
			diag.ContextCleanup = d.SIWC.ContextCleanup
		}
	})
	plusShared := isPlusSharedCacheSessionActive(ctx)
	restartMissingHistory := func(reason string) error {
		var cleanup *database.SessionContextCleanup
		var rebuildErr error
		full, input, cleanup, rebuildErr = rebuildSIWCMissingHistory(ctx, body, input, historyErr)
		if rebuildErr != nil {
			return rebuildErr
		}
		body, historyErr = full, nil
		if plusShared {
			if id := siwcUnknownSessionFrom(ctx); id != nil && id.SessionID == "" && id.Result == "skipped_live_context_only" {
				ctx, rebuildErr = e.withUnknownSession(ctx, a, true, credentialOwner)
				if rebuildErr != nil {
					return rebuildErr
				}
			}
		}
		diag.HistoryRestart, diag.ContextCleanup = reason, cleanup
		diag.InputItems, diag.FullBytes = len(input), len(full)
		diag.HistoryRestored = false
		return nil
	}
	supplementedHTTP := mode == "auto" && historyErr == nil && siwcSupplementedSessionHTTPCandidate(ctx)
	// History has already been expanded or made portable for this account.
	// A live-only previous response must still use its producing socket.
	searchFirstHTTP := historyFacts.inspectSearch && historyFacts.searchDeclared && historyErr == nil &&
		(historyFacts.previousID == "" || restored) && (!historyFacts.conversation || changed) && siwcSearchInputIndependent(input)
	if directRefresh != nil && !searchFirstHTTP {
		return siwcUnverifiedSearchContinuation()
	}
	if searchFirstHTTP {
		mode = "http"
		diag.TransportDecision = siwcSearchFirstHTTP
		diag.Continuation = &siwcPrefixDiagnostic{Reason: siwcSearchFirstHTTP}
	} else if supplementedHTTP {
		mode = "http"
		diag.TransportDecision = "supplemented_session_http"
		diag.Continuation = &siwcPrefixDiagnostic{Reason: diag.TransportDecision}
		e.routing.supplementedSessionHTTP.Add(1)
	}
	// An HTTP pin can recover full history, but cannot continue a live-only
	// response ID. Give the producing socket first chance on a cache miss.
	if mode == "auto" && historyErr == nil && e.applyHTTPAffinity(ctx, &diag) {
		mode = "http"
	}
	// Plus shared-cache requests keep one pool-wide (owner, model) unknown-session
	// batch across WS and HTTP, including keys that prefer HTTP for stateless calls.
	if !supplementedHTTP || plusShared {
		ctx, err = e.withUnknownSession(ctx, a, historyErr == nil, credentialOwner)
		if err != nil {
			return nil, err
		}
	}
	cacheRoute := siwcHTTPRouteFrom(ctx)
	if cacheRoute != nil {
		cacheRoute.hintsBlocked = cacheRoute.hintsBlocked || branch || changed || dropped != 0 || historyFacts.conversation || siwcAgentChanged(ctx)
		if cacheRoute.PlusShared && historyErr == nil && !cacheRoute.hintsBlocked {
			e.bindSharedCacheBatch(ctx, cacheRoute)
		}
		if b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); b != nil && historyErr == nil && !cacheRoute.hintsBlocked {
			compact, _ := ctx.Value(siwcCompactionRequestKey{}).(bool)
			if !compact && !restored && previousID == "" {
				if cacheRoute.Chat {
					cacheRoute.bindChatCachePrefix(ctx, historyFacts.promptSeed, input, a.ID(), credentialOwner, owner)
				} else if !b.localSummary {
					diag.SummaryKeyRestored = e.summaryHints.resume(ctx, input)
				}
			}
			if cacheRoute.Strict && !b.localSummary && !compact && !diag.SummaryKeyRestored && !b.hasCompactionHistory && (previousID == "" || restored) {
				diag.ReplayKeyRestored = e.prepareReplayPrompt(ctx, input, diag.FullBytes, &historyFacts)
			}
		}
	}
	var httpReservation *siwcHTTPReservation
	prepareError := func(err error, adaptation siwcRequestAdaptation) (*http.Response, error) {
		missing, ok := err.(*swUnexecutedTask)
		if !ok {
			return nil, err
		}
		diag.Adaptation = adaptation
		diag.Transport, diag.SentItems, diag.SentBytes = "not_started", 0, 0
		warmup := historyErr == nil && diag.HistoryRestart == "" && gjson.Get(borrowedJSONString(body), "generate").Type == gjson.False
		return missing.response(ctx, diag, model, owner, a.ID(), credentialOwner, input, warmup, &e.routing), nil
	}
	if mode != "http" {
		auth.SIWCAgentFromContext(ctx).Phase("waiting_ws")
		acquireStarted := time.Now()
		policy := siwcAcquisitionPolicy{
			recovery:           recovery,
			capacityHTTP:       mode == "auto" && historyErr == nil && historyFacts.previousID == "" && !historyFacts.conversation,
			missingHistoryHTTP: mode == "auto" && canRebuildSIWCMissingHistory(ctx, input, historyErr),
			convergedFullInput: historyErr == nil && historyFacts.previousID == "" && !historyFacts.conversation,
		}
		if previousID == "" {
			policy.continuationInput = input
		}
		policy.edgeCooldownHTTP = mode == "auto" && (historyErr == nil || policy.missingHistoryHTTP)
		p, release, acquireErr := e.acquireWithTransportPolicy(ctx, a, v, owner, siwcTransportSession(ctx, session), model, proxy, previousID, policy)
		auth.SIWCAgentFromContext(ctx).Phase("websocket")
		siwcRecordDuration(ctx, "acquire", acquireStarted)
		AddWsAcquireDuration(ctx, time.Since(acquireStarted))
		httpPinned := acquireErr == nil && mode == "auto" && historyErr == nil && e.applyHTTPAffinity(ctx, &diag)
		// A queued borrower's socket may have retired while it waited. Check
		// the leased connection before shaping a WS delta or obtaining a client.
		if acquireErr == nil && !httpPinned && policy.edgeCooldownHTTP && p.conn == nil && e.edgeWSCooldown.inspect(siwcEdgeWSKey(a.ID(), proxy), false).cooling {
			if reserved := e.reserveHTTP(proxy, siwcEdgeCooldownHTTP); reserved != nil {
				p.failedHandshake = true
				release()
				acquireErr = reserved
			}
		}
		if acquireErr != nil {
			if recovery != nil && ctx.Err() == nil {
				return recovery.denied(), nil
			}
			if reserved, ok := acquireErr.(*siwcHTTPReservation); ok {
				httpReservation = reserved
			} else {
				if ctx.Err() != nil || mode == "ws" || isSIWCSessionBusy(acquireErr) {
					return nil, acquireErr
				}
				diag.Fallback = "pool_busy"
			}
		} else if httpPinned {
			// Another queued request may have selected HTTP while we waited.
			e.mu.Lock()
			p.httpFallback = true
			e.mu.Unlock()
			release()
		} else {
			if recovery != nil && (p.conn == nil || !p.connected.Load() || p.socketRevision != recovery.revision || p.registrationID != recovery.registration) {
				release()
				return recovery.denied(), nil
			}
			// A verified full replay can restore hosted search without using
			// the previous socket's capability set. Never retire a live-only
			// prefix, change the credential, or undo a pinned transport.
			if p.restoreSearchAfterCompaction && p.conn != nil && recovery == nil &&
				historyErr == nil && !historyFacts.conversation && (previousID == "" || restored) &&
				!changed && dropped == 0 && diag.ContextCleanup == nil && swRequestsHostedSearch(body) &&
				siwcSearchInputIndependent(input) {
				p.connectionOrigin = "post_compaction_search"
				p.replacedConnectionAgeMS = p.connectionAge().Milliseconds()
				p.replacedConnectionCloseCode = 0
				p.recordRetirement(p.connectionOrigin, nil)
				p.resetWebsocket()
			}
			reused := p.conn != nil
			diag.Continuation = &siwcPrefixDiagnostic{Reason: "new_connection"}
			if p.conn == nil && p.connectionOrigin != "" && p.connectionOrigin != "new_session" {
				diag.Continuation.Reason = p.connectionOrigin
			}
			previous := ""
			wireItems := input
			var baseHashes [][32]byte
			if historyErr != nil {
				// An explicit continuation with no portable history must stay
				// on its verified producer. A new or blank cache key only
				// changes cache locality. A different principal cannot reuse it.
				if previousID == "" || p.conn == nil || p.lastID != previousID ||
					cacheRoute != nil && p.lastPromptOwner != cacheRoute.PromptOwnerV1 {
					if err := restartMissingHistory("cache_miss_no_live_connection"); err != nil {
						release()
						return nil, err
					}
					wireItems = input
					diag.Result = "ws_missing_history_restart"
					diag.Continuation.Reason = "missing_history_restart"
				} else {
					previous, baseHashes = p.lastID, append([][32]byte{}, p.hashes...)
					if route := siwcHTTPRouteFrom(ctx); route != nil && route.inheritPrompt && !siwcAgentChanged(ctx) && p.cacheRoute.Key == route.Key {
						route.PromptKeyV1 = p.lastPromptKey
					}
					diag.Result = "ws_delta_live_context"
					diag.Continuation.Reason = "live_previous_id"
				}
			} else if p.conn != nil {
				diag.Continuation.Reason = "missing_previous_id"
				if p.lastID != "" {
					prefixStarted := time.Now()
					var edits siwcReplayEdits
					matched, comparison := siwcCompareReplayPrefix(input, p.hashes, p.evidence, !changed && !branch && !p.chat && !siwcAgentChanged(ctx), &edits, compactTraceDetails(ctx))
					if matched && !p.samePromptScope(cacheRoute, &historyFacts) {
						matched = false
						comparison.Reason = "prompt_scope_changed"
					}
					if matched && !p.searchReceipts.matches(&historyFacts, input, p.lastID) {
						matched = false
						comparison.Reason = "search_echo_mismatch"
					}
					siwcRecordDuration(ctx, "prefix", prefixStarted)
					diag.Continuation = &comparison
					if matched {
						if cacheRoute != nil && cacheRoute.Strict && !cacheRoute.hintsBlocked && cacheRoute.implicitPrompt &&
							cacheRoute.PromptKeyV1 == "" && p.cacheRoute.Key == cacheRoute.Key && p.lastPromptKey != "" {
							cacheRoute.inheritPrompt, cacheRoute.PromptKeyV1 = true, p.lastPromptKey
						}
						if comparison.EquivalentItems > 0 && !p.chat {
							// Latch the caller's proven-equivalent bytes under the socket
							// lease so later turns match on the fast path even after this
							// turn's evidence rotates out of the bounded tail.
							edits.apply(p.hashes)
							p.storeCompletedEdge(p.hashes)
						}
						previous, wireItems = p.lastID, input[len(p.hashes):]
						diag.Result = "ws_delta"
						if p.chat {
							diag.Continuation.Reason = "matched_chat_projection"
						}
					}
				}
			}
			// W3 (lead_fixed_user_ws_mode=full_replay): a live-socket delta turn
			// with local full history is converted into a portable full-history
			// replay with the lead_fixed_user rewrite on a fresh socket. Any
			// expansion failure, dropped item, or rewrite skip keeps the original
			// live continuation so no dangling previous_response_id is ever sent.
			var fullReplay *leadFixedUserWSFullReplayPlan
			fullReplaySkip := ""
			if previous != "" && historyErr == nil && recovery == nil && searchRefresh == nil && directRefresh == nil &&
				leadFixedUserWSFullReplayEligible(ctx, body) {
				fullReplay, fullReplaySkip = prepareLeadFixedUserWSFullReplay(ctx, full, input, historyFacts.expanded, a, v, owner)
			}
			encodeStarted := time.Now()
			var wsBody []byte
			var adaptation siwcRequestAdaptation
			var bodyErr error
			if fullReplay != nil {
				wsBody, adaptation = fullReplay.body, fullReplay.adaptation
				previous, baseHashes = "", nil
				reused = false
				diag.Result = "ws_full_replay"
				diag.Continuation = &siwcPrefixDiagnostic{Reason: "lead_fixed_user_ws_full_replay"}
				if p.conn != nil {
					p.connectionOrigin = "lead_fixed_user_ws_full_replay"
					p.replacedConnectionAgeMS = p.connectionAge().Milliseconds()
					p.replacedConnectionCloseCode = 0
					p.recordRetirement(p.connectionOrigin, nil)
					p.resetWebsocket()
				}
			} else {
				wsBody, adaptation, bodyErr = prepareSIWCWireItems(ctx, body, wireItems, previous, a, v, owner, input, &historyFacts)
				if bodyErr == nil && fullReplaySkip != "" {
					adaptation.LeadFixedUserSkipReason = fullReplaySkip
				}
			}
			if bodyErr == nil {
				wsBody, bodyErr = siwcReuseFlatTools(wsBody, p.flatToolsHash, &adaptation)
			}
			siwcRecordDuration(ctx, "encode", encodeStarted)
			if bodyErr != nil {
				// No frame was sent. Return the empty pool slot immediately.
				p.failedHandshake = p.conn == nil
				release()
				return prepareError(bodyErr, adaptation)
			}
			// Decide using the actual delta frame, never the original full body.
			// An explicit SIWCTransport="ws" override intentionally bypasses this
			// proactive ceiling; a real upstream 1009 still falls back below.
			if len(wsBody) > maxPayload && mode == "auto" {
				diag.Fallback = "ws_payload_size"
				diag.WSCandidateBytes = len(wsBody)
				e.pinHTTPFallback(ctx, &diag, p)
				release()
			} else {
				diag.Transport = "websocket"
				diag.SentItems = adaptation.sentItemCount(ctx, wsBody)
				diag.SentBytes = len(wsBody)
				diag.ConnectionReused = reused
				if reused {
					e.routing.wsReused.Add(1)
					if p.convergedBorrow {
						e.routing.convergedWSReused.Add(1)
					}
				}
				diag.Adaptation = adaptation
				recordSIWCPromptRewrite(ctx, adaptation)
				if !siwcFastForward(ctx) {
					diag.CacheContext = siwcCacheContextWithAdaptation(wsBody, adaptation)
					diag.Attachments = siwcAttachmentTransfer(input, len(input)-len(wireItems), historyErr == nil, bool(responseParserFor(ctx)))
				}
				client, clientErr := e.transportClientForContext(ctx, proxy, true)
				if clientErr != nil {
					p.failedHandshake = p.conn == nil
					release()
					return nil, clientErr
				}
				var fullBody func() []byte
				if historyErr == nil {
					fullBody = func() []byte { return historyFacts.fullBody(full) }
				}
				resp, fallback, wsErr := e.startWS(ctx, a, v, client, p, release, wsBody, fullBody, input, baseHashes, proxy, diag, policy.edgeCooldownHTTP)
				if wsErr == nil {
					return resp, nil
				}
				if wsErr == errSIWCSearchHTTP {
					// Only this request changes transport. Its full history has
					// already been verified before releasing the WS lease.
					diag.TransportDecision = "web_search_retry_http"
					diag.Continuation = &siwcPrefixDiagnostic{Reason: diag.TransportDecision}
				} else if reserved, ok := wsErr.(*siwcHTTPReservation); ok {
					httpReservation = reserved
				} else {
					sizeFallback := errors.Is(wsErr, errSIWCRecoveryNeedsHTTP) || ws.CloseStatus(wsErr) == ws.StatusMessageTooBig
					if !fallback || mode == "ws" && !sizeFallback {
						return nil, wsErr
					}
					switch {
					case errors.Is(wsErr, errSIWCRecoveryNeedsHTTP):
						diag.Fallback = "ws_recovery_payload_size"
					case ws.CloseStatus(wsErr) == ws.StatusMessageTooBig:
						diag.Fallback = "ws_message_too_big"
					default:
						diag.Fallback = "ws_handshake_unavailable"
					}
					e.pinHTTPFallback(ctx, &diag, p)
				}
			}
		}
	}
	if httpReservation != nil {
		defer httpReservation.release()
		ctx = context.WithValue(ctx, siwcHTTPReservationKey{}, httpReservation)
		diag.TransportDecision = httpReservation.decision
		diag.Continuation = &siwcPrefixDiagnostic{Reason: diag.TransportDecision}
		if httpReservation.decision == siwcEdgeCooldownHTTP {
			e.routing.edgeWSCooldownHTTP.Add(1)
		} else {
			e.routing.capacityHTTP.Add(1)
		}
	}
	if historyErr != nil {
		if err := restartMissingHistory("cache_miss_http"); err != nil {
			return nil, err
		}
	}
	auth.SIWCAgentFromContext(ctx).Phase("http")
	diag.Transport = "http"
	if diag.Continuation == nil {
		reason := "http_selected"
		if diag.Fallback != "" {
			reason = diag.Fallback
		}
		diag.Continuation = &siwcPrefixDiagnostic{Reason: reason}
	}
	diag.Result = "http_full_history"
	diag.SentItems = len(input)
	diag.ConnectionReused = false
	if !siwcFastForward(ctx) {
		diag.Attachments = siwcFullAttachmentReplay(diag.Attachments, input, bool(responseParserFor(ctx)))
	}
	encodeStarted := time.Now()
	var wire siwcStreamWire
	var adaptation siwcRequestAdaptation
	if expanded := historyFacts.expanded; expanded != nil {
		// Terminal encoding in this attempt. The WS path cloned the top-level
		// map, so both transports derive the cache key from the caller's value.
		var retained []json.RawMessage
		if directRefresh == nil && diag.TransportDecision != siwcSearchFirstHTTP && responseParserFor(ctx) == preparedResponseParser && reuseLargeRequestScans {
			retained = input
		}
		wire, adaptation, err = prepareSIWCExpandedWire(ctx, expanded.fields, expanded.input, "", false, a, v, owner, retained)
	} else {
		wire.raw, adaptation, err = prepareSIWCHTTPRequestContext(ctx, full, a, v, owner)
	}
	siwcRecordDuration(ctx, "encode", encodeStarted)
	if err != nil {
		return prepareError(err, adaptation)
	}
	if directRefresh != nil && sha256.Sum256(wire.bytes()) != directRefresh.bodyHash {
		return siwcUnverifiedSearchContinuation()
	}
	diag.Adaptation = adaptation
	recordSIWCPromptRewrite(ctx, adaptation)
	if !siwcFastForward(ctx) {
		diag.CacheContext = siwcCacheContextWithAdaptation(wire.raw, adaptation)
	}
	diag.SentBytes = wire.size()
	diag.SentItems = adaptation.sentItemCount(ctx, wire.raw)
	if configuredMode == "auto" && diag.Fallback != "" {
		e.pinHTTPFallback(ctx, &diag, nil)
	}
	client, err := e.transportClientForContext(ctx, proxy, false)
	if err != nil {
		return nil, err
	}
	return e.startHTTP(ctx, a, v, client, owner, wire, input, proxy, diag)
}

func recordSIWCTransport(ctx context.Context, diag siwcContinuationDiagnostic) {
	recordSIWCTransportWithSocket(ctx, diag, nil)
}

func recordSIWCTransportWithSocket(ctx context.Context, diag siwcContinuationDiagnostic, socket *siwcConnection) {
	sessionID := siwcUpstreamSessionID(ctx)
	plusShared := isPlusSharedCacheSessionActive(ctx)
	if route := siwcHTTPRouteFrom(ctx); route != nil {
		diag.CacheSessionSource = "generated"
		diag.CacheSessionPooled = route.cacheBatchID != ""
		if route.PlusShared {
			diag.CacheSessionSource = "generated_shared"
		}
		if route.SessionID != "" {
			diag.CacheSessionSource = "client"
			if route.PlusShared {
				diag.CacheSessionSource = "explicit_shared"
			}
		} else if route.chatPrefix != "" {
			diag.CacheSessionSource = "chat_prefix"
		}
	}
	// A reused socket keeps its original handshake. A new POST or redial
	// must still see this turn's route, including resets and batch rotations.
	if socket != nil && socket.handshakeSessionID != "" {
		sessionID, diag.CacheSessionPooled = socket.handshakeSessionID, socket.handshakePooled
	}
	diag.CacheSessionHash = hashRiskIdentity(sessionID)
	diag.CacheSessionIDPrefix = siwcCacheSessionIDPrefix(sessionID)
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		diag.TransportScopeKind = binding.transportScopeKind
		if binding.transportSession != "" {
			diag.TransportScopeHash = hashRiskIdentity(binding.transportSession)
		}
	}
	if isSIWCStandaloneSearch(ctx) {
		diag.Operation = "alpha_search"
	}
	if identity := siwcUnknownSessionFrom(ctx); identity != nil {
		diag.UnknownSession = identity
		if identity.SessionID != "" {
			diag.CacheSessionSource = "unknown_convergence"
			if plusShared {
				switch diag.Transport {
				case "websocket":
					diag.CacheSessionSource = "unknown_session_ws"
				case "http":
					diag.CacheSessionSource = "unknown_session_http"
				default:
					diag.CacheSessionSource = "unknown_session_pending"
				}
			}
		}
	}
	diag.Timing = siwcTimingSnapshot(ctx)
	diag.Websocket = siwcWebsocketSnapshot(ctx)
	diag.ConnectionQueue = siwcConnectionQueueSnapshot(ctx)
	if l := auth.SIWCAgentFromContext(ctx); l != nil {
		value := l.SIWCAgentSelection
		diag.Agent = &value
	}
	diag.WSContSkipReason = classifySIWCWSContSkipReason(&diag)
	siwcDiagnosticObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
		copy := diag
		d.SIWC = &copy
	})
}

func (e *siwcExecutor) completed(ctx context.Context, a *auth.Account, v *auth.SIWCCredentials, owner string, input []json.RawMessage, event []byte, base [][32]byte, needHashes bool, cacheRetained ...*bool) (string, [][32]byte, error) {
	if compact, _ := ctx.Value(siwcCompactionRequestKey{}).(bool); compact && siwcCompactionOutputStart(gjson.GetBytes(event, "response.output")) < 0 {
		return "", nil, errSIWCCompactionMissing
	}
	if isSIWCStandaloneSearch(ctx) {
		auth.SIWCAgentFromContext(ctx).Completed(owner, "")
		e.store.RecordSIWCAgentProxySuccess(ctx)
		return gjson.GetBytes(event, "response.id").String(), nil, nil
	}
	id, hashes, err := siwcCacheCompletedWithHashes(ctx, owner, a.ID(), v.OwnerID(), input, event, base, needHashes, cacheRetained...)
	if err == nil && id != "" {
		commitSWTaskEvidence(ctx)
		auth.SIWCAgentFromContext(ctx).Completed(owner, id)
		e.store.RecordSIWCAgentProxySuccess(ctx)
		binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
		if compact, _ := ctx.Value(siwcCompactionRequestKey{}).(bool); compact {
			var before []json.RawMessage
			if len(base) == 0 {
				before = input
			}
			e.checkpointHints.remember(ctx, event, before)
		} else if binding != nil && binding.localSummary {
			e.summaryHints.remember(ctx, event)
		}
		if binding != nil && binding.completed != nil {
			binding.completed(ctx, a, id, gjson.GetBytes(event, "response.model").String())
		}
	}
	return id, hashes, err
}

func siwcPublicEvent(ctx context.Context, a *auth.Account, data []byte) ([]byte, error) {
	frame := gjson.Parse(borrowedJSONString(data))
	kind := frame.Get("type").String()
	if search := siwcAlphaSearchStateFrom(ctx); search != nil {
		search.observe(data)
	}
	switch kind {
	case "codex.response.metadata", "response.metadata", "responsesapi.response.metadata":
		if !siwcFastForward(ctx) {
			UpstreamTransportObserver(ctx).observeResponseMetadata(kind, data)
		}
	}
	// Public response IDs retain SIWC continuation semantics. Optional tickets
	// use a separately scoped mapper, never the native Codex/BPS binding.
	public, err := maskResponseEvent(ctx, a, data, false, frame)
	if err != nil {
		return public, err
	}
	if !sameSIWCForwardBuffer(data, public) {
		kind = responseEventType(public)
	}
	if kind == "codex.response.metadata" {
		public, err = sjson.SetBytes(public, "type", "response.metadata")
	}
	if err == nil {
		if decision, ok := ctx.Value(siwcEchoServiceTierKey{}).(siwcEchoServiceTierDecision); ok && (decision.tier != "" || decision.observeActual) {
			binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
			if decision.observeActual {
				binding.observeAstraResponseTier(frame, kind)
				return public, nil
			}
			echoTier := decision.tier
			response := gjson.Get(borrowedJSONString(public), "response")
			if response.IsObject() && (kind != "response.failed" || response.Get("service_tier").Exists()) {
				binding.recordObservedActualServiceTier(gjson.GetBytes(data, "response.service_tier").String())
				public, err = sjson.SetBytes(public, "response.service_tier", echoTier)
			} else if gjson.GetBytes(public, "service_tier").Exists() {
				binding.recordObservedActualServiceTier(gjson.GetBytes(data, "service_tier").String())
				public, err = sjson.SetBytes(public, "service_tier", echoTier)
			}
		}
	}
	return public, err
}

func aggregateSIWCResponse(resp *http.Response, compact ...bool) (*http.Response, error) {
	defer resp.Body.Close()
	var result []byte
	status := http.StatusOK
	err := ReadSSEStreamWithEvent(resp.Body, func(_ string, event []byte) bool {
		switch gjson.GetBytes(event, "type").String() {
		case "response.completed", "response.incomplete":
			result = []byte(gjson.GetBytes(event, "response").Raw)
			return false
		case "response.failed", "error", "response.error":
			outcome := classifyResponseFailedOutcome(event)
			status = outcome.logStatusCode
			if status < 400 {
				status = http.StatusBadGateway
			}
			failure := gjson.GetBytes(event, "response.error")
			if !failure.Exists() {
				failure = gjson.GetBytes(event, "error")
			}
			if !failure.IsObject() {
				// A standalone error may carry code/message at the root.
				failure = gjson.ParseBytes(event)
			}
			result = []byte(`{"error":` + failure.Raw + `}`)
			return false
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if len(result) == 0 || !gjson.ValidBytes(result) {
		return nil, io.ErrUnexpectedEOF
	}
	if len(compact) > 0 && compact[0] && status == http.StatusOK {
		if gjson.GetBytes(result, "status").String() != "completed" || siwcCompactionOutputStart(gjson.GetBytes(result, "output")) < 0 {
			return nil, errSIWCCompactionMissing
		}
		result, err = sjson.SetBytes(result, "object", "response.compaction")
		if err != nil {
			return nil, err
		}
	}
	resp.StatusCode = status
	resp.Header.Del("Content-Length")
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Type", "application/json")
	resp.ContentLength = int64(len(result))
	resp.Body = io.NopCloser(bytes.NewReader(result))
	return resp, nil
}

// Each upload gets a fresh header watchdog. Do not install another trace
// on top of the previous attempt's callbacks.
func (e *siwcExecutor) siwcHTTPTrace(ctx context.Context, cancel context.CancelFunc, headerWait *siwcHeaderWait, persistent bool) context.Context {
	setSIWCAdmissionPhase(ctx, "http_connection")
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn:      func(httptrace.GotConnInfo) { setSIWCAdmissionPhase(ctx, "http_write") },
		WroteHeaders: func() { markSIWCModelWrite(ctx) },
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				headerWait.arm(e.upstreamDataTimeout(), cancel)
				siwcRecordPayloadSent(ctx, persistent)
				recordSIWCAdmissionPayload(ctx)
			}
		},
	})
}

func (e *siwcExecutor) attachSIWCHTTPIdle(resp *http.Response, cancel context.CancelFunc) *siwcIdleBody {
	// Keep the event observer outermost: SSE lifecycle diagnostics and bounded
	// terminal-tail cleanup deliberately recognize the traced body.
	idle := &siwcIdleBody{timeout: e.upstreamIdleTimeout(), cancel: cancel}
	if traced, ok := resp.Body.(*tracedResponseBody); ok {
		idle.ReadCloser, traced.ReadCloser = traced.ReadCloser, idle
	} else {
		idle.ReadCloser, resp.Body = resp.Body, idle
	}
	return idle
}

func (e *siwcExecutor) startHTTP(ctx context.Context, a *auth.Account, v *auth.SIWCCredentials, client *http.Client, owner string, upload siwcStreamWire, input []json.RawMessage, proxy string, diag siwcContinuationDiagnostic) (*http.Response, error) {
	// Only top-level controls use the compact framing. Errors and hashes need the full wire.
	body := upload.raw
	requestCtx, cancel := context.WithCancel(ctx)
	persistent := diag.Adaptation.waitsForReasoning(body)
	compact, _ := ctx.Value(siwcCompactionRequestKey{}).(bool)
	var headerWait *siwcHeaderWait
	if compact || persistent {
		headerWait = &siwcHeaderWait{}
	}
	traceCtx := e.siwcHTTPTrace(requestCtx, cancel, headerWait, persistent)
	req, err := upload.httpRequest(traceCtx, e.endpoint)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header = siwcSessionHeaders(ctx, v.AccessToken, siwcUserAgent())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	RecordUpstreamUserAgent(ctx, req.UserAgent())
	if err := ConsumeAPIKeyModelRequestQuota(ctx, siwcWireModel(body)); err != nil {
		cancel()
		return nil, err
	}
	httpStarted := time.Now()
	resp, err := doTracedUpstreamSized(client, req, a, proxy, upload.size(), body)
	if headerWait.finish() {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		resp = nil
		err = BlockTransportReplay(siwcUpstreamDataTimeoutError{})
	}
	if resp != nil {
		observeSWGatewayHeaders(ctx, a, v, resp.Header, "http")
	}
	siwcRecordDuration(ctx, "http_headers", httpStarted)
	// The traced HTTP call starts a new attempt. Attach SIWC diagnostics to
	// that attempt, not the previous WS attempt or the initial placeholder.
	recordSIWCTransport(ctx, diag)
	if err != nil {
		setSIWCAdmissionPhase(ctx, "http_failed")
		cancel()
		if errors.Is(err, errSIWCTransportQueueTimeout) {
			UpstreamTransportObserver(ctx).Failure("gateway", "connection_queue", http.StatusServiceUnavailable)
		}
		return nil, &siwcRequestError{cause: err, info: SIWCResponseInfo{Transport: "http", Endpoint: e.endpoint}}
	}
	if resp.StatusCode == http.StatusOK {
		e.store.NoteSIWCRequestStart(a, httpStarted)
	}
	responseInfo := attachSIWCResponseDiagnostic(resp, "http", e.endpoint, resp.StatusCode)
	if resp.StatusCode == http.StatusUnauthorized && diag.TransportDecision == siwcSearchFirstHTTP {
		if state, _ := ctx.Value(siwcAttemptStateKey{}).(*siwcAttemptState); state != nil {
			state.directSearch = &siwcSearchRefreshProof{
				credentialOwner: v.OwnerID(), bodyHash: sha256.Sum256(upload.bytes()),
				migrated: diag.AccountChanged, cleaned: diag.ContextCleanup != nil,
			}
		}
	}
	setSIWCAdmissionPhase(ctx, "upstream_read")
	idle := e.attachSIWCHTTPIdle(resp, cancel)
	if diag.Adaptation.canRecoverSearch(ctx) {
		reason, failure := inspectSIWCHTTPSearchRejection(resp)
		nativeReject := reason != "" && isNativeSearchResponses(ctx)
		if nativeReject {
			diag.observeNativeSearchRejection(ctx, reason, failure, resp.StatusCode, v.OwnerID())
		}
		if repaired := diag.nextSearchFrame(ctx, upload.bytes(), reason, 0); repaired != nil {
			cancel()
			_ = resp.Body.Close()
			return e.startHTTP(ctx, a, v, client, owner, siwcStreamWire{raw: repaired}, input, proxy, diag)
		}
		if nativeReject {
			cancel()
			_ = resp.Body.Close()
			setSIWCSearchErrorResponse(resp, failure, reason)
			return resp, nil
		}
	}
	observer := UpstreamTransportObserver(ctx)
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusBadRequest && observer != nil {
			resp.Body = &encryptedErrorObserver{ReadCloser: resp.Body, record: func(failure []byte) {
				upload.recordRejection(ctx, observer, failure)
			}}
		}
		resp.Body = &siwcCancelBody{ReadCloser: resp.Body, cancel: cancel}
		return resp, nil
	}
	if headerWait != nil {
		idle.dataTimeout = e.upstreamDataTimeout()
	}
	compactProjection := newSIWCCompactionProjection(ctx)
	responseInfo.projectedCompaction = compactProjection != nil
	responseInfo.persistent = persistent
	source := resp.Body
	reader, writer := io.Pipe()
	stopPipeCancel := closeSIWCPipeOnCancel(ctx, writer)
	resp.Body = &siwcCancelBody{ReadCloser: reader, cancel: cancel}
	rejectionWire := upload
	if len(upload.inserts) == 0 {
		rejectionWire = retainSIWCStreamWire(ctx, body, input, diag.SentItems)
	}
	go func() {
		defer stopPipeCancel()
		defer func() { _ = source.Close() }()
		defer cancel()
		terminal := false
		var search siwcSearchCompletion
		var identity responseStreamIdentity
		trackSearch := diag.Adaptation.nativeSearchResponses && diag.Adaptation.hostedWebSearch
		altTerminal := diag.Adaptation.compactOrSearch(ctx)
		var writeErr error
		var frameScratch siwcPipeFrame
		outputCollector := newResponseOutputCollector()
		agentProjection := newSIWCAgentProjection(diag.Adaptation.agentTools)
		receive := func(event string, data []byte) bool {
			if idle.dataTimeout > 0 && len(bytes.TrimSpace(data)) > 0 {
				idle.eventReceived()
			}
			kind := responseEventType(data)
			siwcRecordEventTiming(ctx, kind, data)
			if altTerminal && swAlternateTerminal(kind) {
				data = swAlternateTerminalData(kind, data)
				kind = responseEventType(data)
			}
			if kind == "response.failed" || isStandaloneResponseError(kind) {
				rejectionWire.recordRejection(ctx, observer, data)
			}
			e.observeAgentEvent(ctx, a, data, kind)
			var agentEmit bool
			data, writeErr = identity.observe(ctx, kind, data)
			if writeErr != nil {
				return false
			}
			data, agentEmit, writeErr = agentProjection.project(kind, data)
			if writeErr != nil {
				return false
			}
			if !agentEmit {
				return true
			}
			if diag.Adaptation.readableToolResults {
				data, writeErr = siwcReadableToolEvent(kind, data)
				if writeErr != nil {
					return false
				}
			}
			if compactProjection == nil {
				outputCollector.Add(data)
			}
			if trackSearch {
				search.observe(kind, data)
			}
			if kind == "response.completed" || kind == "response.incomplete" {
				recordSIWCReasoningResponse(ctx, data)
				if compactProjection == nil {
					data = restoreMissingResponseOutputsInEvent(data, outputCollector.Items())
				}
				if kind == "response.completed" && trackSearch {
					kind, data = search.validateTerminal(ctx, data, diag.Adaptation.requireNativeSearch)
				}
			}
			var emit bool
			data, emit, writeErr = compactProjection.project(data)
			if writeErr != nil {
				return false
			}
			if !emit {
				return true
			}
			if kind == "response.completed" {
				if diag.Adaptation.resumesCompaction {
					recordSWCompactionResume(ctx, data)
				}
				_, _, cacheErr := e.completed(ctx, a, v, owner, input, data, nil, false)
				if cacheErr != nil {
					writeErr = cacheErr
					return false
				}
				if diag.Adaptation.PastAgentPartsMissing > 0 {
					e.routing.agentTasksCompletedAfterOmission.Add(1)
				}
			}
			terminal = siwcTerminal(kind)
			if terminal {
				recordSIWCAdmissionTerminal(ctx, kind)
			}
			public, privacyErr := siwcPublicEvent(ctx, a, data)
			if privacyErr != nil {
				writeErr = privacyErr
				return false
			}
			if publicKind := responseEventType(public); publicKind != "" {
				event = publicKind
			}
			if terminal {
				finishSIWCHTTPTail(requestCtx, cancel, source)
			}
			setSIWCAdmissionPhase(ctx, "downstream_write")
			if writeErr = compactProjection.writePrefix(ctx, a, writer); writeErr != nil {
				return false
			}
			writeErr = frameScratch.write(writer, event, public)
			if writeErr == nil {
				setSIWCAdmissionPhase(ctx, "upstream_read")
			}
			return writeErr == nil && !terminal
		}
		readErr := ReadSSEStreamWithEvent(source, receive)
		if writeErr != nil {
			readErr = writeErr
		} else if readErr == nil && !terminal {
			readErr = io.ErrUnexpectedEOF
		}
		if readErr != nil && compactProjection != nil {
			readErr = BlockTransportReplay(readErr)
		}
		_ = writer.CloseWithError(readErr)
	}()
	return resp, nil
}

type siwcCancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
	done   <-chan struct{}
}

func (b *siwcCancelBody) Close() error {
	b.cancel()
	err := b.ReadCloser.Close()
	if b.done != nil {
		// A terminal frame can reach the handler before its producer releases
		// the socket. Join cleanup so the next sequential request cannot take
		// an overflow connection or observe state still owned by this one.
		<-b.done
	}
	return err
}
func siwcTerminal(kind string) bool {
	switch kind {
	case "response.completed", "response.failed", "response.incomplete", "error", "response.error":
		return true
	}
	return false
}

func (e *siwcExecutor) startWS(ctx context.Context, a *auth.Account, v *auth.SIWCCredentials, client *http.Client, p *siwcConnection, release func(), body []byte, fullBody func() []byte, input []json.RawMessage, baseHashes [][32]byte, proxy string, diag siwcContinuationDiagnostic, edgeHTTP bool) (*http.Response, bool, error) {
	recoveredRequest := siwcHandshakeRecovery(ctx) != nil
	p.recordLeaseSocket()
	p.setLeasePhase("handshake")
	flatToolsHash := siwcNextFlatToolsHash(body, diag.Adaptation, p.flatToolsHash)
	requestCtx, cancel := context.WithCancel(ctx)
	stopLifetime := context.AfterFunc(p.lifetime, cancel)
	originalCancel := cancel
	cancel = func() { stopLifetime(); originalCancel() }
	record := beginUpstreamTrace(ctx, a, proxy, true)
	recordSIWCTransportWithSocket(ctx, diag, p)
	observer := UpstreamTransportObserver(ctx)
	observer.redactSecret(v.AccessToken)
	observer.Endpoint(e.endpoint)
	wsEndpoint := strings.Replace(strings.Replace(e.endpoint, "https://", "wss://", 1), "http://", "ws://", 1)
	wsStatus := 0
	if p.conn != nil {
		wsStatus = http.StatusSwitchingProtocols
	}
	wsDiagnostic := siwcWebsocketDiagnostic{ConnectionID: p.diagnosticID, HandshakeStatus: wsStatus, ExecutorID: e.diagnosticID, PoolKeyHash: p.key, RouteHash: p.route, CompletedBeforeRequest: p.completedRequests.Load(), ReplacedConnection: p.retired, activity: p.activity, started: time.Now(), connectedAt: p.connectedAt}
	if !p.lastCompletedAt.IsZero() {
		elapsed := max(0, time.Since(p.lastCompletedAt).Milliseconds())
		wsDiagnostic.SinceLastCompletedMS = &elapsed
	}
	wsDiagnostic.IdleTimeoutSeconds = int(siwcWSIdleTimeout() / time.Second)
	wsDiagnostic.MaxLifetimeSeconds = int(siwcWSMaxLifetime / time.Second)
	wsDiagnostic.ConnectionAgeMS = p.connectionAge().Milliseconds()
	wsDiagnostic.ConnectionOrigin = p.connectionOrigin
	if p.conn != nil {
		wsDiagnostic.ConnectionOrigin = "reused"
	} else {
		wsDiagnostic.ReplacedConnectionAgeMS = p.replacedConnectionAgeMS
		wsDiagnostic.ReplacedConnectionCloseCode = p.replacedConnectionCloseCode
	}
	wsDiagnostic.publish(ctx)
	receivedFrames := 0
	observeEvent := func(data []byte) {
		receivedFrames++
		wsDiagnostic.event(data)
		if siwcConnectionLimitRejected(data) {
			// Retire this socket, but preserve the actual error and never replay
			// the current model request. A later caller can use a fresh socket.
			p.connectionOrigin = "upstream_connection_limit"
			p.replacedConnectionAgeMS = p.connectionAge().Milliseconds()
			wsDiagnostic.ConnectionAgeMS = p.replacedConnectionAgeMS
		}
	}
	compatibilityOpened := false
	failureStage := "handshake"
	fail := func(err error, fallback bool) (*http.Response, bool, error) {
		p.setLeasePhase("closing")
		if TransportReplayBlocked(err) {
			observer.update(func(d *UpstreamTransportDiagnostic) {
				d.ReplayBlocked = true
				d.ReplayDecision = "blocked_ambiguous_delivery"
			})
		}
		wsDiagnostic.failed(requestCtx, failureStage, err)
		p.resetFailedWebsocket(failureStage, err)
		if fallback && diag.ConfiguredTransport == "auto" {
			switch {
			case errors.Is(err, errSIWCRecoveryNeedsHTTP):
				diag.Fallback = "ws_recovery_payload_size"
			case ws.CloseStatus(err) == ws.StatusMessageTooBig:
				diag.Fallback = "ws_message_too_big"
			default:
				diag.Fallback = "ws_handshake_unavailable"
			}
			// Publish before releasing the lease so a queued request cannot
			// revive WS between this rejection and the HTTP fallback.
			e.pinHTTPFallback(ctx, &diag, p)
		}
		cancel()
		release()
		return nil, fallback, &siwcRequestError{cause: err, info: SIWCResponseInfo{Transport: "websocket", Endpoint: wsEndpoint, HTTPStatus: wsStatus}}
	}
	dial := func() (*http.Response, bool, error) {
		edgeKey := siwcEdgeWSKey(a.ID(), proxy)
		p.handshakeHeaders = nil
		wsDiagnostic.ConnectionID, wsDiagnostic.HandshakeStatus = "", 0
		wsDiagnostic.activity, wsDiagnostic.connectedAt = nil, time.Time{}
		wsDiagnostic.ConnectionAgeMS = 0
		handshakeStarted := time.Now()
		defer func() {
			siwcRecordDuration(ctx, "handshake", handshakeStarted)
			AddWsAcquireDuration(ctx, time.Since(handshakeStarted))
		}()
		dialCtx, dialCancel := context.WithTimeoutCause(requestCtx, siwcWSHandshakeTimeout, errSIWCWSHandshakeDeadline)
		activity := &siwcSocketActivity{}
		dialOptions := &ws.DialOptions{
			HTTPClient: client,
			OnPingReceived: func(context.Context, []byte) bool {
				activity.pings.Add(1)
				activity.lastPing.Store(time.Now().UnixMilli())
				return true // Keep the library's automatic Pong reply enabled.
			},
			OnPongReceived: func(context.Context, []byte) {
				activity.pongs.Add(1)
				activity.lastPong.Store(time.Now().UnixMilli())
			},
		}
		ApplyCodexWebsocketProfile(dialOptions)
		var edgeRejection bool
		open := func() (*ws.Conn, *http.Response, error) {
			if err := dialCtx.Err(); err != nil {
				return nil, nil, err
			}
			ticket := e.edgeWSCooldown.inspect(edgeKey, true)
			decision := "healthy"
			if ticket.cooling {
				decision = "cooldown_ws_only"
				if edgeHTTP {
					if reserved := e.reserveHTTP(proxy, siwcEdgeCooldownHTTP); reserved != nil {
						return nil, nil, reserved
					}
					decision = "cooldown_http_full"
				}
				e.routing.compatibilityDials.Add(1)
			} else if ticket.probeID != 0 {
				decision = "recovery_probe"
				e.routing.recoveryProbes.Add(1)
			}
			outcome := siwcWSOtherOutcome
			defer func() { e.edgeWSCooldown.finish(edgeKey, ticket, outcome) }()
			wsDiagnostic.HandshakeDecision = decision
			wsDiagnostic.UpgradeAttempts++
			dialOptions.HTTPHeader = siwcSessionHeaders(ctx, v.AccessToken, p.userAgent)
			RecordUpstreamUserAgent(ctx, p.userAgent)
			observer.OutboundHTTPIdentity(dialOptions.HTTPHeader)
			e.routing.upgradeAttempts.Add(1)
			e.routing.upgradesInFlight.Add(1)
			defer e.routing.upgradesInFlight.Add(-1)
			conn, resp, err := ws.Dial(dialCtx, wsEndpoint, dialOptions)
			if resp != nil {
				observeSWGatewayHeaders(ctx, a, v, resp.Header, "websocket")
			}
			edgeRejection = err != nil && siwcEdgeWASMUpgradeRejected(resp, e.endpoint)
			if edgeRejection {
				e.routing.edgeDenials.Add(1)
				outcome = siwcWSEdgeDenied
			} else if err == nil {
				outcome = siwcWSUpgraded
				if ticket.cooling {
					compatibilityOpened = true
					e.routing.compatibilityOpened.Add(1)
				}
			}
			return conn, resp, err
		}
		conn, handshake, err := open()
		// A proxy 502/503/504 before the first payload is not evidence that
		// this account cannot decrypt its own history. Retry this exact grant
		// once before the outer policy considers switching accounts. Keep the
		// original handshake deadline and never replay a sent inference.
		if err != nil && !wsDiagnostic.PayloadWritten && wsDiagnostic.HandshakeRetries == 0 && handshake != nil && dialCtx.Err() == nil {
			status := handshake.StatusCode
			if delay, retry := siwcHandshakeRetryDelay(handshake); retry {
				timer := time.NewTimer(delay)
				select {
				case <-dialCtx.Done():
					timer.Stop()
					_ = handshake.Body.Close()
					handshake, err = nil, dialCtx.Err()
				case <-timer.C:
					_ = handshake.Body.Close()
					wsDiagnostic.HandshakeRetries, wsDiagnostic.HandshakeRetryStatus = 1, status
					wsDiagnostic.publish(ctx)
					conn, handshake, err = open()
				}
			}
		}
		if _, redirect := err.(*siwcHTTPReservation); redirect {
			dialCancel()
			p.failedHandshake = true
			cancel()
			release()
			return nil, false, err
		}
		dialCancel()
		if handshake != nil {
			wsStatus = handshake.StatusCode
			wsDiagnostic.HandshakeStatus = wsStatus
			observer.ResponseHeaders(handshake.StatusCode, handshake.Header, true)
			p.handshakeHeaders = captureUsageResponseHeaders(nil, handshake.Header, []string{v.AccessToken}, compactTraceDetails(ctx))
		}
		p.failedHandshake = err != nil
		if err != nil {
			if errors.Is(err, errSIWCTransportQueueTimeout) {
				// Local admission pressure is not evidence that the upstream lacks
				// WS support; never pin the conversation to HTTP for this error.
				failureStage = "connection_queue"
				return fail(err, false)
			}
			if handshake == nil && requestCtx.Err() != nil {
				return fail(requestCtx.Err(), false)
			}
			// A transient network/handshake failure says nothing about WS
			// support. Only explicit unsupported responses may pin HTTP.
			fallback := false
			if handshake != nil {
				fallback = handshake.StatusCode == 404 || handshake.StatusCode == 405 || handshake.StatusCode == 426 || handshake.StatusCode == 501
				if fallback && handshake.Body != nil {
					body, _ := io.ReadAll(io.LimitReader(handshake.Body, upstreamErrorBodyReadMaxBytes))
					_ = handshake.Body.Close()
					handshake.Body = io.NopCloser(bytes.NewReader(body))
					fallback = !isHardStopUpstreamPolicy(body)
				}
				if !fallback {
					headers := p.handshakeHeaders
					// coder/websocket retains the failed handshake body. Keep the
					// real 401/403/429 and retry headers for existing error policy.
					info := attachSIWCResponseDiagnostic(handshake, "websocket", wsEndpoint, handshake.StatusCode, headers)
					info.edgeWASMWSRejection = edgeRejection
					if edgeRejection && !wsDiagnostic.PayloadWritten && failureStage == "handshake" && p.transportScopeKind != "isolated_request" {
						info.recovery = &siwcRejectedHandshake{executor: e, account: a, poolKey: p.key, proxy: proxy, credentialOwner: v.OwnerID(), revision: diag.CredentialRevision, registration: p.registrationID}
					}
					_, _, _ = fail(err, false)
					return handshake, false, nil
				}
				_ = handshake.Body.Close()
			}
			if handshake == nil {
				return fail(siwcHandshakeTransportError(err), false)
			}
			return fail(ErrInternalError("SIWC WebSocket 握手失败", err), fallback)
		}
		conn.SetReadLimit(64 << 20)
		// OutboundHTTPIdentity captured these headers before the dial. Share
		// that sanitized snapshot with later turns on this physical socket.
		if trace := snapshotUpstreamTrace(ctx).Transport; trace != nil && trace.OutboundIdentity != nil {
			p.handshakeIdentity = trace.OutboundIdentity.HTTP
		}
		wsStatus = http.StatusSwitchingProtocols
		p.diagnosticID = NewUpstreamSessionUUID()
		wsDiagnostic.ConnectionID, wsDiagnostic.HandshakeStatus = p.diagnosticID, wsStatus
		p.conn = conn
		p.handshakeSessionID = dialOptions.HTTPHeader.Get("Session-Id")
		if route := siwcHTTPRouteFrom(ctx); route != nil {
			p.handshakePooled = route.cacheBatchID != "" && route.cacheBatchID == p.handshakeSessionID
		}
		p.connectedAt = handshakeStarted
		p.activity = activity
		p.socketRevision = diag.CredentialRevision
		p.recordLeaseSocket()
		wsDiagnostic.activity, wsDiagnostic.connectedAt = activity, handshakeStarted
		wsDiagnostic.CompletedBeforeRequest = 0
		wsDiagnostic.SinceLastCompletedMS = nil
		p.retired = nil
		p.replacedConnectionAgeMS = 0
		p.replacedConnectionCloseCode = 0
		wsDiagnostic.ConnectionAgeMS = 0
		p.connected.Store(true)
		e.routing.wsOpened.Add(1)
		p.completedRequests.Store(0)
		p.socketReader = newSIWCSocketReader(p.lifetime, conn, &p.connected, activity, e.keepaliveSettings, func(reader *siwcSocketReader) {
			e.reclaimClosedIdleSocket(p, reader)
		}, siwcGatewayKey(ctx, a, v), &p.pendingReadBytes)
		p.socketReader.idleTimeout = e.upstreamIdleTimeout()
		p.socketReader.dataTimeout = e.upstreamDataTimeout()
		e.notifyRecoveredSocket(p.key)
		wsDiagnostic.publish(ctx)
		p.connectionOrigin = "reused" // A later failure belongs to this new socket.
		return nil, false, nil
	}
	rejectBeforeWrite := func(err error) (*http.Response, bool, error) {
		// No frame was sent. Keep the socket, read pump, and replay proof
		// available to its next owner. Reclaim a never-opened pool entry.
		p.failedHandshake = p.conn == nil
		if quota := apiKeyModelRequestError(err); quota != nil {
			observer.Failure("gateway", "request_quota", 0)
		}
		cancel()
		release()
		return nil, false, err
	}
	wireModel := siwcWireModel(body)
	if p.conn == nil {
		if err := previewColdModelRequestQuota(ctx, wireModel); err != nil {
			return rejectBeforeWrite(err)
		}
		if response, fallback, err := dial(); response != nil || err != nil {
			return response, fallback, err
		}
	} else {
		RecordUpstreamUserAgent(ctx, p.userAgent)
		observer.updateOutboundIdentity(func(identity *outboundIdentityDiagnostic) {
			identity.HTTP = p.handshakeIdentity
		})
	}
	if err := ConsumeAPIKeyModelRequestQuota(ctx, wireModel); err != nil {
		return rejectBeforeWrite(err)
	}
	observer.Endpoint(e.endpoint)
	observer.update(func(d *UpstreamTransportDiagnostic) {
		d.HandshakeResponseHeaders, d.HandshakeStatus = p.handshakeHeaders, wsStatus
	})
	observer.ResponsesInput(body, nil, "/v1/responses")
	recordSIWCTransportWithSocket(ctx, diag, p)
	readCtx := requestCtx
	persistent := false
	sendFrame := func(frame []byte, stagePrefix string) ([]byte, [][]byte, error) {
		failureStage = stagePrefix + "write"
		p.setLeasePhase(failureStage)
		if err := p.socketReader.beginTurn(diag.Adaptation.compactOrSearch(ctx), siwcGatewayKey(ctx, a, v)); err != nil {
			return nil, nil, err
		}
		writeStarted := time.Now()
		writeCtx, stopWrite := context.WithTimeout(requestCtx, e.upstreamIdleTimeout())
		markSIWCModelWrite(ctx)
		writeErr := p.conn.Write(writeCtx, ws.MessageText, frame)
		stopWrite()
		siwcRecordDuration(ctx, "write", writeStarted)
		if writeErr != nil {
			// Keep the peer's close reason. An ambiguous write is never replayed.
			if peerErr, _ := p.socketReader.failure(); peerErr != nil {
				writeErr = errors.Join(writeErr, peerErr)
			}
			observer.Phase("ambiguous")
			return nil, nil, BlockTransportReplay(writeErr)
		}
		// A peer can accept a complete frame then disconnect before any
		// response event. The outer retry loop needs this phase immediately.
		observer.Phase("after_payload")
		e.store.NoteSIWCRequestStart(a, writeStarted)
		if recoveredRequest && stagePrefix == "" {
			e.routing.edgeRetrySent.Add(1)
		}
		persistent = diag.Adaptation.waitsForReasoning(frame)
		siwcRecordPayloadSent(ctx, persistent)
		wsDiagnostic.PayloadWritten = true
		p.recordLeasePayload()
		failureStage = stagePrefix + "read_initial"
		p.setLeasePhase(failureStage)
		readCtx = siwcReadContext(requestCtx, persistent)
		first, metadata, readErr := readSIWCInitialEvent(readCtx, p.socketReader, observeEvent)
		if readErr != nil && ws.CloseStatus(readErr) != ws.StatusMessageTooBig {
			readErr = BlockTransportReplay(readErr)
		}
		return first, metadata, readErr
	}
	first, metadata, err := sendFrame(body, "")
	initialReadErr := err
	resendFullOnFreshWS := func(fullFrame []byte, adaptation siwcRequestAdaptation, rejection string) (*http.Response, bool, error) {
		baseHashes = nil
		p.recordRetirement(rejection, nil)
		wsDiagnostic.ReplacedConnection = p.retired
		p.resetWebsocket()
		diag.Result = "ws_full_history_recovery"
		diag.Continuation = &siwcPrefixDiagnostic{Reason: rejection}
		diag.ConnectionReused = false
		diag.SentItems = adaptation.sentItemCount(ctx, fullFrame)
		diag.SentBytes = len(fullFrame)
		diag.Adaptation = adaptation
		recordSIWCPromptRewrite(ctx, adaptation)
		flatToolsHash = siwcNextFlatToolsHash(fullFrame, adaptation, "")
		diag.CacheContext = siwcCacheContextWithAdaptation(fullFrame, adaptation)
		diag.Attachments = siwcFullAttachmentReplay(diag.Attachments, input, bool(responseParserFor(ctx)))
		wsDiagnostic.PayloadWritten = false
		wsDiagnostic.TerminalEvent = ""
		wsDiagnostic.publish(ctx)
		recordSIWCTransportWithSocket(ctx, diag, p)
		failureStage = "recovery_handshake"
		p.setLeasePhase(failureStage)
		if response, fallback, err := dial(); response != nil || err != nil {
			return response, fallback, err
		}
		body = fullFrame
		first, metadata, err = sendFrame(body, "recovery_")
		if err != nil {
			return fail(err, rejection == "previous_response_rejected" && failureStage == "recovery_read_initial" && ws.CloseStatus(err) == ws.StatusMessageTooBig)
		}
		return nil, false, nil
	}
	if initialReadErr != nil {
		// A 1011 close at read_initial means the upgraded socket was dropped
		// before the backend produced any inference output: readSIWCInitialEvent
		// only loops on connection preamble frames (codex.response.metadata /
		// codex.rate_limits) and returns immediately on any other event, so an
		// error return guarantees zero inference frames were received. When
		// enabled, retry exactly once on a fresh connection to the SAME account.
		// Production measurement on 142 (2026-12-26) showed 0/676 recoveries
		// across 80 accounts / 70 proxies while doubling dials and latency on
		// failing requests, so this stays opt-in via
		// CODEX_SIWC_WS_READ_INITIAL_RETRY=1. An edge-recovery attempt, a
		// different close code, or any failure after the first inference event
		// always keeps strict no-replay semantics.
		if !siwcWSReadInitialRetryEnabled() || recoveredRequest || ws.CloseStatus(initialReadErr) != ws.StatusInternalError || requestCtx.Err() != nil {
			return fail(initialReadErr, failureStage == "read_initial" && ws.CloseStatus(initialReadErr) == ws.StatusMessageTooBig)
		}
		e.routing.readInitialRetries.Add(1)
		wsDiagnostic.failed(requestCtx, failureStage, initialReadErr)
		wsDiagnostic.ReadInitialRetries++
		wsDiagnostic.ReadInitialRetryCloseCode = int(ws.StatusInternalError)
		wsDiagnostic.ReadInitialRetryPreambleEvents = receivedFrames
		wsDiagnostic.FailureStage, wsDiagnostic.CloseCode, wsDiagnostic.Failure, wsDiagnostic.FailedAtUnixMS = "", 0, nil, 0
		wsDiagnostic.PayloadWritten, wsDiagnostic.TerminalEvent = false, ""
		siwcDiagnosticObserver(ctx).update(func(upstream *UpstreamTransportDiagnostic) {
			if upstream.ErrorSource == "upstream_ws" && upstream.ErrorStage == "read_initial" {
				upstream.ErrorSource, upstream.ErrorStage, upstream.CloseCode = "", "", 0
			}
		})
		if gjson.GetBytes(body, "previous_response_id").String() != "" {
			// A delta references connection-local state on the dead socket.
			// Rebuild a self-contained full frame before dialing a new socket.
			var full []byte
			if fullBody != nil {
				full = fullBody()
			}
			if len(full) == 0 {
				var cleanup *database.SessionContextCleanup
				full, input, cleanup, err = rebuildSIWCMissingHistory(requestCtx, body, input, siwcContextUnavailable())
				if err != nil {
					return fail(initialReadErr, false)
				}
				diag.HistoryRestart, diag.ContextCleanup = "read_initial_1011_cache_miss", cleanup
				diag.InputItems, diag.FullBytes = len(input), len(full)
				diag.HistoryRestored = false
			}
			fullFrame, adaptation, encodeErr := prepareSIWCAccountRequestContext(ctx, full, true, a, v, p.owner)
			if encodeErr != nil {
				return fail(initialReadErr, false)
			}
			limit := diag.WSMaxPayloadBytes
			if limit <= 0 {
				limit = e.wsPayloadLimit()
			}
			if len(fullFrame) > limit {
				return fail(errSIWCRecoveryNeedsHTTP, true)
			}
			if resp, fallback, resendErr := resendFullOnFreshWS(fullFrame, adaptation, "read_initial_1011"); resp != nil || resendErr != nil {
				return resp, fallback, resendErr
			}
		} else {
			p.resetFailedWebsocket(failureStage, initialReadErr)
			wsDiagnostic.ReplacedConnection = p.retired
			wsDiagnostic.publish(ctx)
			recordSIWCTransportWithSocket(ctx, diag, p)
			failureStage = "retry_handshake"
			p.setLeasePhase(failureStage)
			if response, fallback, dialErr := dial(); response != nil || dialErr != nil {
				return response, fallback, dialErr
			}
			first, metadata, err = sendFrame(body, "retry_")
			if err != nil {
				return fail(err, false)
			}
		}
		e.routing.readInitialRecovered.Add(1)
	}
	// An explicit rejection of the previous ID did not start inference. Retry
	// once with full context, before exposing any events. The public endpoint
	// can close the socket after this error, so recovery uses a fresh connection.
	if gjson.GetBytes(body, "previous_response_id").String() != "" && siwcPreviousResponseRejected(first) && !recoveredRequest {
		wsDiagnostic.RecoveryAttempts++
		failureStage = "recovery_prepare"
		p.setLeasePhase(failureStage)
		var full []byte
		if fullBody != nil {
			full = fullBody()
		}
		if len(full) == 0 {
			var cleanup *database.SessionContextCleanup
			full, input, cleanup, err = rebuildSIWCMissingHistory(requestCtx, body, input, siwcContextUnavailable())
			if err != nil {
				return fail(err, false)
			}
			diag.HistoryRestart, diag.ContextCleanup = "live_previous_rejected_cache_miss", cleanup
			diag.InputItems, diag.FullBytes = len(input), len(full)
			diag.HistoryRestored = false
		}
		encodeStarted := time.Now()
		fullFrame, adaptation, err := prepareSIWCAccountRequestContext(ctx, full, true, a, v, p.owner)
		siwcRecordDuration(ctx, "encode", encodeStarted)
		if missing, ok := err.(*swUnexecutedTask); ok {
			// A rejected delta did not start inference. Retire its stale
			// previous ID and report the terminal decision from the full
			// history without dialing again or changing transport.
			owner := p.owner
			p.recordRetirement("previous_response_rejected", nil)
			p.resetWebsocket()
			wsDiagnostic.publish(ctx)
			cancel()
			release()
			diag.Adaptation = adaptation
			return missing.response(ctx, diag, gjson.GetBytes(body, "model").Str, owner, a.ID(), v.OwnerID(), input, false, &e.routing), false, nil
		}
		if err != nil {
			return fail(err, false)
		}
		limit := diag.WSMaxPayloadBytes
		if limit <= 0 {
			limit = e.wsPayloadLimit()
		}
		if len(fullFrame) > limit {
			return fail(errSIWCRecoveryNeedsHTTP, true)
		}
		if resp, fallback, err := resendFullOnFreshWS(fullFrame, adaptation, "previous_response_rejected"); resp != nil || err != nil {
			return resp, fallback, err
		}
	}
	for diag.Adaptation.canRecoverSearch(requestCtx) && gjson.GetBytes(first, "type").String() == "error" {
		reason := siwcSearchRejectionFrom(first)
		repairBody := body
		fullImageRetry := false
		if reason != "" && isNativeSearchResponses(ctx) {
			diag.observeNativeSearchRejection(ctx, reason, first, 0, p.credentialOwner)
			fullAvailable := fullBody != nil && diag.HistoryRestart == "" && !diag.AccountChanged && diag.OpaqueItemsDropped == 0 && diag.ContextCleanup == nil
			canChangeTransport := reason == siwcSearchUnavailable && fullAvailable && !recoveredRequest && diag.Adaptation.Native.TransportRetry == "" && requestCtx.Err() == nil
			if canChangeTransport && diag.ConfiguredTransport == "auto" {
				diag.recordNativeSearchRetry(ctx, "http")
				cancel()
				release()
				return nil, false, errSIWCSearchHTTP
			}

			// A WS delta can omit search declarations accepted on the prior
			// turn. Reapply image narrowing to the full, verified transcript.
			fullImageRetry = reason == siwcImageSearchUnavailable && fullAvailable && !diag.Adaptation.Native.TextOnly && gjson.GetBytes(body, "previous_response_id").String() != ""
			freshWS := canChangeTransport && diag.ConfiguredTransport == "ws"
			if fullImageRetry || freshWS {
				frame, adaptation, buildErr := prepareSIWCAccountRequestContext(ctx, fullBody(), true, a, v, p.owner)
				if buildErr != nil {
					// Cannot prove lossless replay; surface the tool rejection.
					repairBody, fullImageRetry = nil, false
				} else if fullImageRetry {
					diag.Adaptation, repairBody = adaptation, frame
				} else if len(frame) <= e.wsPayloadLimit() {
					diag.recordNativeSearchRetry(ctx, "ws")
					adaptation.siwcSearchRecovery = diag.Adaptation.siwcSearchRecovery
					wsDiagnostic.RecoveryAttempts++
					if resp, fallback, err := resendFullOnFreshWS(frame, adaptation, "web_search_unavailable"); resp != nil || err != nil {
						return resp, fallback, err
					}
					continue
				}
			}
		}
		repaired := diag.nextSearchFrame(requestCtx, repairBody, reason, e.wsPayloadLimit())
		if repaired == nil {
			if reason != "" && diag.Adaptation.Native != nil {
				resp := &http.Response{Header: make(http.Header)}
				setSIWCSearchErrorResponse(resp, first, reason)
				attachSIWCResponseDiagnostic(resp, "websocket", wsEndpoint, wsStatus, p.handshakeHeaders)
				// This request was rejected before inference. Preserve the
				// producer's previous response, especially for live-only history.
				wsDiagnostic.FailureStage = "search_validation"
				wsDiagnostic.publish(ctx)
				cancel()
				release()
				return resp, false, nil
			}
			break
		}
		body = repaired
		if fullImageRetry {
			baseHashes = nil
			diag.Result = "ws_full_history_recovery"
			diag.Continuation = &siwcPrefixDiagnostic{Reason: "image_search_unavailable"}
			diag.CacheContext = siwcCacheContextWithAdaptation(body, diag.Adaptation)
			diag.Attachments = siwcFullAttachmentReplay(diag.Attachments, input, bool(responseParserFor(ctx)))
		}
		recordSIWCPromptRewrite(ctx, diag.Adaptation)
		flatToolsHash = siwcNextFlatToolsHash(body, diag.Adaptation, p.flatToolsHash)
		wsDiagnostic.RecoveryAttempts++
		wsDiagnostic.TerminalEvent = ""
		observer.ResponsesInput(body, nil, "/v1/responses")
		recordSIWCTransportWithSocket(ctx, diag, p)
		first, metadata, err = sendFrame(body, "recovery_")
		if err != nil {
			return fail(err, false)
		}
	}
	if siwcTerminal(gjson.GetBytes(first, "type").String()) && gjson.GetBytes(first, "type").String() != "response.completed" && gjson.GetBytes(first, "type").String() != "response.incomplete" {
		observer.Event(first)
		recordSIWCWireRejection(ctx, observer, body, first)
		outcome := classifyResponseFailedOutcome(first)
		failureStage = "upstream_event"
		_, _, _ = fail(errors.New("SIWC inference rejected"), false)
		status := outcome.logStatusCode
		if status < 400 {
			status = 502
		}
		errorBody := gjson.GetBytes(first, "error")
		if !errorBody.Exists() {
			errorBody = gjson.GetBytes(first, "response.error")
		}
		payload := []byte(`{"error":` + errorBody.Raw + `}`)
		if !gjson.ValidBytes(payload) {
			payload = first
		}
		resp := &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(payload))}
		info := attachSIWCResponseDiagnostic(resp, "websocket", wsEndpoint, wsStatus, p.handshakeHeaders)
		info.terminalEvent = true
		info.terminalQuota429 = IsSIWCUsageLimit429(nil, first)
		return resp, false, nil
	}
	reader, writer := io.Pipe()
	stopPipeCancel := closeSIWCPipeOnCancel(requestCtx, writer)
	done := make(chan struct{})
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: &siwcCancelBody{ReadCloser: reader, cancel: cancel, done: done}}
	for _, event := range metadata {
		gjson.GetBytes(event, "headers").ForEach(func(key, value gjson.Result) bool {
			if isTurnStateField(key.String()) && value.Type == gjson.String && resp.Header.Get(codexTurnStateHeader) == "" {
				resp.Header.Set(codexTurnStateHeader, value.String())
			}
			return true
		})
	}
	compactProjection := newSIWCCompactionProjection(ctx)
	responseInfo := attachSIWCResponseDiagnostic(resp, "websocket", strings.Replace(strings.Replace(e.endpoint, "https://", "wss://", 1), "http://", "ws://", 1), http.StatusSwitchingProtocols, p.handshakeHeaders)
	responseInfo.projectedCompaction = compactProjection != nil
	responseInfo.persistent = persistent
	record(resp)
	wsDiagnostic.publish(ctx)
	rejectionWire := retainSIWCStreamWire(ctx, body, input, diag.SentItems)
	go func() {
		defer close(done)
		defer cancel()
		defer release()
		defer stopPipeCancel()
		terminal, completed := false, false
		var search siwcSearchCompletion
		var identity responseStreamIdentity
		trackSearch := diag.Adaptation.nativeSearchResponses && diag.Adaptation.hostedWebSearch
		data := first
		pending := append(metadata, first)
		var streamErr error
		var frameScratch siwcPipeFrame
		outputCollector := newResponseOutputCollector()
		agentProjection := newSIWCAgentProjection(diag.Adaptation.agentTools)
		for {
			if len(pending) > 0 {
				data, pending = pending[0], pending[1:]
			}
			kind := responseEventType(data)
			if kind == "response.failed" || isStandaloneResponseError(kind) {
				rejectionWire.recordRejection(ctx, observer, data)
			}
			e.observeAgentEvent(ctx, a, data, kind)
			if !gjson.ValidBytes(data) || kind == "" {
				failureStage = "event_decode"
				streamErr = errors.New("invalid SIWC WebSocket event")
				break
			}
			siwcRecordEventTiming(ctx, kind, data)
			observer.Event(data)
			var agentEmit bool
			data, streamErr = identity.observe(ctx, kind, data)
			if streamErr != nil {
				failureStage = "response_id"
				break
			}
			data, agentEmit, streamErr = agentProjection.project(kind, data)
			if streamErr != nil {
				break
			}
			if diag.Adaptation.readableToolResults {
				data, streamErr = siwcReadableToolEvent(kind, data)
				if streamErr != nil {
					failureStage = "response_projection"
					break
				}
			}
			if compactProjection == nil {
				outputCollector.Add(data)
			}
			if trackSearch {
				search.observe(kind, data)
			}
			if kind == "response.completed" || kind == "response.incomplete" {
				recordSIWCReasoningResponse(ctx, data)
				if compactProjection == nil {
					data = restoreMissingResponseOutputsInEvent(data, outputCollector.Items())
				}
				if kind == "response.completed" && trackSearch {
					kind, data = search.validateTerminal(ctx, data, diag.Adaptation.requireNativeSearch)
				}
			}
			terminal = siwcTerminal(kind)
			var emit bool
			data, emit, streamErr = compactProjection.project(data)
			emit = emit && agentEmit
			if terminal {
				if recoveredRequest && kind == "response.completed" && streamErr == nil {
					e.routing.edgeRetryCompleted.Add(1)
				}
				p.recordLeaseTerminal(kind)
			}
			if streamErr != nil {
				failureStage = "response_projection"
				break
			}
			if kind == "response.completed" {
				if diag.Adaptation.resumesCompaction {
					recordSWCompactionResume(ctx, data)
				}
				p.setLeasePhase("history_cache")
				var cacheRetained bool
				matchCallerHistory := !diag.Adaptation.searchInputChanged
				id, hashes, cacheErr := e.completed(ctx, a, v, p.owner, input, data, baseHashes, matchCallerHistory, &cacheRetained)
				if cacheErr != nil {
					failureStage = "history_cache"
					streamErr = cacheErr
					break
				}
				if diag.Adaptation.PastAgentPartsMissing > 0 {
					e.routing.agentTasksCompletedAfterOmission.Add(1)
				}
				if !cacheRetained && p.unknownSessionID != "" {
					// Keep the only surviving history on its original socket.
					// Reuse the existing cache write outcome, without a cache read.
					e.mu.Lock()
					if strings.HasPrefix(p.reuseGroup, "converged:") {
						p.reuseGroup = ""
					}
					e.mu.Unlock()
				}
				p.lastID, p.hashes = id, hashes
				p.storeCompletedEdge(hashes)
				p.lastPromptKey, p.lastPromptOwner = "", ""
				if route := siwcHTTPRouteFrom(ctx); route != nil && id != "" {
					p.lastPromptKey, p.lastPromptOwner = route.PromptKeyV1, route.PromptOwnerV1
				}
				p.flatToolsHash = flatToolsHash
				if siwcCompactionOutputStart(gjson.GetBytes(data, "response.output")) >= 0 {
					// Declarations precede the compacted history and may no longer
					// be active. Let the next turn resend its current tools.
					p.flatToolsHash = ""
				}
				if !matchCallerHistory || p.chat || compactProjection != nil || len(hashes) == 0 ||
					(diag.Result != "ws_delta" && diag.Result != "ws_delta_live_context") {
					p.searchReceipts = siwcSearchReceipts{}
				}
				if matchCallerHistory {
					var receipts *siwcSearchReceipts
					if !p.chat && compactProjection == nil && len(hashes) != 0 {
						receipts = &p.searchReceipts
					}
					p.evidence = siwcCompletionEvidenceWithPolicy(input, data, len(baseHashes), receipts, compactTraceDetails(ctx), preserveEncryptedItems(ctx))
				} else {
					// The caller kept the original inline tools. Only an explicit
					// live continuation may rely on the version accepted upstream.
					p.evidence = nil
				}
				if compactProjection != nil {
					// Expand the checkpoint on the next turn. Hosted search may
					// need a fresh socket to restore its declarations.
					p.lastID, p.lastPromptKey, p.lastPromptOwner, p.hashes, p.evidence = "", "", "", nil, nil
					p.storeCompletedEdge(nil)
					p.restoreSearchAfterCompaction = true
				}
				if p.chat && matchCallerHistory {
					p.rememberChatProjection(input, data, baseHashes, compactTraceDetails(ctx))
				}
				e.mu.Lock()
				e.bindResponseConnectionLocked(p, id)
				e.mu.Unlock()
				completed = true
				p.completedRequests.Add(1)
				p.lastCompletedAt = time.Now()
			}
			var public []byte
			var privacyErr error
			if emit {
				public, privacyErr = siwcPublicEvent(ctx, a, data)
			}
			if privacyErr != nil {
				failureStage = "response_projection"
				streamErr = privacyErr
				break
			}
			if terminal {
				if kind == "error" || kind == "response.failed" {
					wsDiagnostic.FailureStage = "upstream_event"
				}
				// Consumers may finalize their usage log as soon as they read the
				// terminal frame, without draining the pipe to EOF.
				wsDiagnostic.publish(ctx)
			}
			failureStage = "downstream_write"
			p.setLeasePhase(failureStage)
			if emit {
				if streamErr = compactProjection.writePrefix(ctx, a, writer); streamErr != nil {
					break
				}
				streamErr = frameScratch.write(writer, responseEventType(public), public)
			}
			if streamErr != nil || terminal {
				break
			}
			if len(pending) > 0 {
				continue
			}
			failureStage = "upstream_read"
			p.setLeasePhase(failureStage)
			data, streamErr = p.socketReader.read(readCtx)
			if streamErr != nil {
				break
			}
			observeEvent(data)
		}
		if compatibilityOpened && completed && streamErr == nil && wsDiagnostic.TerminalEvent == "response.completed" {
			e.routing.compatibilityCompleted.Add(1)
		}
		if !completed || streamErr != nil {
			p.setLeasePhase("closing")
			p.resetFailedWebsocket(failureStage, streamErr)
		}
		if streamErr == nil && !terminal {
			streamErr = io.ErrUnexpectedEOF
		}
		if streamErr != nil {
			if compactProjection != nil {
				streamErr = BlockTransportReplay(streamErr)
			}
			wsDiagnostic.failed(requestCtx, failureStage, streamErr)
		} else {
			if wsDiagnostic.TerminalEvent == "error" || wsDiagnostic.TerminalEvent == "response.failed" {
				wsDiagnostic.FailureStage = "upstream_event"
			}
			wsDiagnostic.publish(ctx)
		}
		// EOF readers can release their outer admission immediately. Retire
		// this lease first; release is idempotent with the deferred cleanup.
		release()
		_ = writer.CloseWithError(streamErr)
	}()
	return resp, false, nil
}

func siwcPreviousResponseRejected(event []byte) bool {
	if gjson.GetBytes(event, "type").String() != "error" || isHardStopUpstreamPolicy(event) {
		return false
	}
	code := gjson.GetBytes(event, "error.code").String()
	if code == "previous_response_not_found" {
		return true
	}
	// SIWC also returns this exact validation error without an error.code.
	// Do not match arbitrary error text: other failures may have run inference.
	return code == "" && gjson.GetBytes(event, "error.type").String() == "invalid_request_error" &&
		strings.TrimSpace(gjson.GetBytes(event, "error.message").String()) == "Invalid `previous_response_id`."
}

// Upstream metadata can precede previous_response_not_found or a size close.
// It does not start inference and must not commit the public stream before
// the bounded full-history recovery/fallback decision has been made.
// siwcWSReadInitialRetryEnabled gates the single same-account fresh-connection
// retry after a read_initial close 1011. Default OFF: measured 0/676 recoveries
// on 142 while doubling WS dials on failing requests. Set
// CODEX_SIWC_WS_READ_INITIAL_RETRY=1/true/on to enable.
func siwcWSReadInitialRetryEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("CODEX_SIWC_WS_READ_INITIAL_RETRY"))) {
	case "1", "true", "yes", "y", "on":
		return true
	default:
		return false
	}
}

func readSIWCInitialEvent(ctx context.Context, reader *siwcSocketReader, observe func([]byte)) ([]byte, [][]byte, error) {
	var metadata [][]byte
	for i := 0; i < 16; i++ {
		data, err := reader.read(ctx)
		if err != nil {
			return nil, nil, err
		}
		observe(data)
		kind := responseEventType(data)
		siwcRecordEventTiming(ctx, kind, data)
		switch kind {
		case "codex.response.metadata", "codex.rate_limits":
			// Optional preamble remains bounded and is only exposed after the
			// recovery decision, through the same privacy mapper as other events.
			if len(data) <= 64<<10 {
				metadata = append(metadata, data)
			}
			continue
		default:
			return data, metadata, nil
		}
	}
	return nil, nil, errors.New("too many SIWC WebSocket metadata events")
}
