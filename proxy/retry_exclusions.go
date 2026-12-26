package proxy

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type retryAccountExclusions struct {
	sessionFailover  *sessionRetryFailover
	dispatchWait     *dispatchWaitBudget
	overflowAttempts int
	quotaFailures    map[int64]bool
	// Retryable failures may exclude a healthy root for this request without
	// changing its persistent health. They are distinct from arbitrary hard exclusions.
	retryFailures map[int64]bool
	hard          map[int64]bool
	soft          map[int64]bool
	transient     map[int64]bool
	recoverable   map[int64]bool
}

// websocketHTTPFallbackState carries the already-acquired account lease across
// a one-time WebSocket -> HTTP transport downgrade. A close 1009 is a transport
// limitation, not a reason to release the account and run the scheduler again.
type websocketHTTPFallbackState struct {
	forcedHTTP bool
	account    *auth.Account
	proxyURL   string
	wsElapsed  time.Duration
	source     string
	fallbackID string
	startedAt  time.Time
}

func (s *websocketHTTPFallbackState) Retain(account *auth.Account, proxyURL string, wsElapsed time.Duration, source string) {
	if s == nil || account == nil {
		return
	}
	s.forcedHTTP = true
	s.account = account
	s.proxyURL = proxyURL
	s.wsElapsed = wsElapsed
	s.source = source
	if s.startedAt.IsZero() {
		s.startedAt = time.Now().Add(-wsElapsed)
	}
	if s.fallbackID == "" {
		s.fallbackID = uuid.NewString()
	}
}

func (s *websocketHTTPFallbackState) Take() (*auth.Account, string, bool) {
	if s == nil || s.account == nil {
		return nil, "", false
	}
	account := s.account
	proxyURL := s.proxyURL
	s.account = nil
	s.proxyURL = ""
	return account, proxyURL, true
}

func (s *websocketHTTPFallbackState) ForceHTTP() bool {
	return s != nil && s.forcedHTTP
}

func (s *websocketHTTPFallbackState) WSElapsed() time.Duration {
	if s == nil {
		return 0
	}
	return s.wsElapsed
}

func (s *websocketHTTPFallbackState) ID() string {
	if s == nil {
		return ""
	}
	return s.fallbackID
}

func (s *websocketHTTPFallbackState) Source() string {
	if s == nil || s.source == "" {
		return "peer_close"
	}
	return s.source
}

func (s *websocketHTTPFallbackState) LogHTTPAttemptCompletion(endpoint string, accountID int64, attemptIndex, httpElapsedMs, httpFirstEventMs, statusCode int) {
	if s == nil || !s.forcedHTTP {
		return
	}
	wsElapsedMs := s.wsElapsed.Milliseconds()
	totalElapsedMs := wsElapsedMs + int64(httpElapsedMs)
	if !s.startedAt.IsZero() {
		totalElapsedMs = time.Since(s.startedAt).Milliseconds()
	}
	totalFirstEventMs := int64(0)
	if httpFirstEventMs > 0 {
		postFirstEventMs := int64(httpElapsedMs - httpFirstEventMs)
		if postFirstEventMs < 0 {
			postFirstEventMs = 0
		}
		totalFirstEventMs = totalElapsedMs - postFirstEventMs
		if totalFirstEventMs < 0 {
			totalFirstEventMs = 0
		}
	}
	log.Printf("WebSocket 1009 HTTP 降级尝试结束 (fallback_id=%s, source=%s, attempt=%d, account=%d, endpoint=%s, status=%d, ws_elapsed_ms=%d, http_elapsed_ms=%d, http_first_event_ms=%d, total_first_event_ms=%d, total_elapsed_ms=%d)",
		s.fallbackID, s.Source(), attemptIndex, accountID, endpoint, statusCode, wsElapsedMs, httpElapsedMs, httpFirstEventMs,
		totalFirstEventMs, totalElapsedMs)
}

func newRetryAccountExclusions() *retryAccountExclusions {
	return &retryAccountExclusions{
		hard:        make(map[int64]bool),
		soft:        make(map[int64]bool),
		transient:   make(map[int64]bool),
		recoverable: make(map[int64]bool),
	}
}

func (r *retryAccountExclusions) MarkHard(accountID int64) {
	if r == nil || accountID == 0 {
		return
	}
	r.hard[accountID] = true
	delete(r.retryFailures, accountID)
	delete(r.soft, accountID)
	delete(r.transient, accountID)
	delete(r.recoverable, accountID)
}

// MarkTransient excludes an account for the current pass through the pool.
// Unlike a hard exclusion, it may be cleared after every candidate has seen a
// recoverable transport, overload, or rate-limit failure in continuous mode.
func (r *retryAccountExclusions) MarkTransient(accountID int64) {
	if r == nil || accountID == 0 {
		return
	}
	if r.hard[accountID] {
		return
	}
	delete(r.soft, accountID)
	r.transient[accountID] = true
	r.recoverable[accountID] = true
}

func (r *retryAccountExclusions) MarkTransportFailure(accountID int64, retryLimit int, policies ...database.ContinuousRetryPolicy) {
	r.MarkRequestFailure(accountID, nil, retryLimit, policies...)
}

// MarkRequestFailure classifies a status-bearing or plain transport error for
// account selection. Keeping the original error matters for WebSocket
// handshake failures and exact error-code selectors: the retry budget may have
// been promoted to unlimited by the policy even though the legacy transport
// classifier only sees a generic dial error.
func (r *retryAccountExclusions) MarkRequestFailure(accountID int64, err error, retryLimit int, policies ...database.ContinuousRetryPolicy) {
	if isHardStopUpstreamPolicyError(err) {
		r.MarkHard(accountID)
		return
	}
	status, payload, statusBearing := continuousRetryHTTPErrorDetails(err)
	var upload *bpsAttachmentUploadError
	if !TransportReplayBlocked(err) && errors.As(err, &upload) && status == http.StatusTooManyRequests {
		// The caller supplies the upload's rate-limit budget. Use the same
		// quota evidence and pool-cycle rules as an inference HTTP 429.
		r.MarkHTTPFailure(accountID, status, payload, retryLimit, retryLimit, policies...)
		return
	}
	if !TransportReplayBlocked(err) && (!statusBearing && !errors.Is(err, context.Canceled) || statusBearing && isTransientRetryHTTPFailure(status, payload)) {
		defer r.noteRetryFailure(accountID)
	}
	policy := continuousRetryPolicyForCall(policies)
	if statusBearing {
		if continuousRetryRequestErrorSelected(policy, err) {
			r.MarkTransient(accountID)
			return
		}
		r.MarkHard(accountID)
		return
	}
	selected := policy.CatchesAllUpstreamFailures() || policy.HasCategory(database.ContinuousRetryCategoryTransport)
	if err != nil {
		selected = policy.MatchesTransport(err.Error())
	}
	if selected || retryLimit == -1 {
		r.MarkTransient(accountID)
		return
	}
	r.MarkHard(accountID)
}

// MarkHTTPFailure keeps account-local and deterministic failures excluded for
// the lifetime of the request, while allowing genuinely recoverable failures
// to participate in another pool cycle when continuous retry is enabled.
func (r *retryAccountExclusions) MarkHTTPFailure(accountID int64, statusCode int, body []byte, generalLimit, rateLimit int, policies ...database.ContinuousRetryPolicy) {
	r.noteQuotaFailure(accountID, statusCode, body)
	if isHardStopUpstreamPolicy(body) {
		r.MarkHard(accountID)
		return
	}
	if isTransientRetryHTTPFailure(statusCode, body) {
		defer r.noteRetryFailure(accountID)
	}
	policy := continuousRetryPolicyForCall(policies)
	if continuousRetryHTTPSelected(policy, statusCode, body) {
		r.MarkTransient(accountID)
		return
	}
	retryLimit := generalLimit
	if statusCode == http.StatusTooManyRequests {
		retryLimit = rateLimit
	}
	if retryLimit == -1 && isTransientRetryHTTPFailure(statusCode, body) {
		r.MarkTransient(accountID)
		return
	}
	r.MarkHard(accountID)
}

func (r *retryAccountExclusions) MarkStreamFailure(accountID int64, outcome streamOutcome, generalLimit, rateLimit int, policies ...database.ContinuousRetryPolicy) {
	r.MarkStreamFailureForEvent(accountID, outcome, "", generalLimit, rateLimit, policies...)
}

func (r *retryAccountExclusions) MarkStreamFailureForEvent(accountID int64, outcome streamOutcome, eventType string, generalLimit, rateLimit int, policies ...database.ContinuousRetryPolicy) {
	r.noteQuotaFailure(accountID, outcome.logStatusCode, outcome.failurePayload)
	failureKind := strings.ToLower(strings.TrimSpace(outcome.failureKind))
	if failureKind == "cyber_policy" || isHardStopUpstreamPolicy(outcome.failurePayload) {
		r.MarkHard(accountID)
		return
	}
	if isTransientRetryHTTPFailure(outcome.logStatusCode, outcome.failurePayload) || outcome.logStatusCode == logStatusUpstreamStreamBreak || failureKind == "timeout" || failureKind == "transport" || outcome.capacityShed {
		defer r.noteRetryFailure(accountID)
	}
	if continuousRetryStreamSelected(outcome, outcome.failurePayload, eventType, policies...) {
		r.MarkTransient(accountID)
		return
	}
	retryLimit := generalLimit
	if outcome.logStatusCode == http.StatusTooManyRequests || strings.Contains(failureKind, "rate_limit") {
		retryLimit = rateLimit
	}
	if retryLimit != -1 {
		r.MarkHard(accountID)
		return
	}
	if outcome.capacityShed {
		r.MarkTransient(accountID)
		return
	}
	switch failureKind {
	case "transport", "timeout", "server", "rate_limited", "rate_limited_model", "model_capacity":
		r.MarkTransient(accountID)
		return
	case "usage_limit", "usage_limited", "unauthorized", "forbidden", "deactivated_workspace", "payment_required_unknown", "version_required", "client", "cyber_policy":
		r.MarkHard(accountID)
		return
	}
	if isTransientRetryHTTPFailure(outcome.logStatusCode, nil) || outcome.logStatusCode == logStatusUpstreamStreamBreak {
		r.MarkTransient(accountID)
		return
	}
	r.MarkHard(accountID)
}

func isTransientRetryHTTPFailure(statusCode int, body []byte) bool {
	if isPermanentQuotaFailure(body) {
		return false
	}
	switch statusCode {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func isPermanentQuotaFailure(body []byte) bool {
	if IsUsageLimitReachedError(body) || IsSIWCUsageLimitError(body) {
		return true
	}
	value := strings.ToLower(strings.Join([]string{
		firstGJSONString(body, "error.code", "response.error.code", "response.status_details.error.code", "code"),
		firstGJSONString(body, "error.type", "response.error.type", "response.status_details.error.type", "type"),
		firstGJSONString(body, "error.message", "response.error.message", "response.status_details.error.message", "message"),
	}, " "))
	for _, marker := range []string{
		"insufficient_quota",
		"quota_exceeded",
		"quota_exhausted",
		"billing_hard_limit",
		"billing_limit_reached",
		"spend_limit",
		"credit_balance",
		"insufficient_balance",
		"usage_limited",
	} {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

func (r *retryAccountExclusions) MarkSoftFirstTokenTimeout(accountID int64) {
	r.MarkSoft(accountID)
	if r != nil && r.soft[accountID] {
		r.noteRetryFailure(accountID)
	}
}

// MarkSoft 把账号加入本次请求的软排除集：调度选号时跳过它，但账号池试完后由
// ResetSoft 清空重来，不会永久搁置请求。用于"重试时暂时避开该账号但不惩罚它"。
func (r *retryAccountExclusions) MarkSoft(accountID int64) {
	if r == nil || accountID == 0 {
		return
	}
	if r.hard[accountID] || r.transient[accountID] {
		return
	}
	r.soft[accountID] = true
}

func (r *retryAccountExclusions) ResetSoft() bool {
	if r == nil || len(r.soft) == 0 {
		return false
	}
	r.soft = make(map[int64]bool)
	return true
}

func (r *retryAccountExclusions) ResetTransient() bool {
	if r == nil || len(r.transient) == 0 {
		return false
	}
	r.transient = make(map[int64]bool)
	return true
}

func (r *retryAccountExclusions) CanContinueTransientCycle() bool {
	return r != nil && len(r.recoverable) > 0
}

func (r *retryAccountExclusions) ForSelection() map[int64]bool {
	if r == nil || (len(r.hard) == 0 && len(r.soft) == 0 && len(r.transient) == 0) {
		return nil
	}
	exclude := make(map[int64]bool, len(r.hard)+len(r.soft)+len(r.transient))
	for id := range r.hard {
		exclude[id] = true
	}
	for id := range r.soft {
		exclude[id] = true
	}
	for id := range r.transient {
		exclude[id] = true
	}
	return exclude
}

// nextBoundedRetryAccount gives hard-capped image/media loops one additional
// pool pass after every policy-selected transient candidate has been tried.
// It never waits and never changes the caller's total-attempt cap.
func nextBoundedRetryAccount(exclusions *retryAccountExclusions, selectAccount func(map[int64]bool) (*auth.Account, string)) (*auth.Account, string) {
	return nextBoundedRetryAccountWithContext(context.Background(), nil, exclusions, selectAccount)
}

func guardRetryAccountContext(ctx context.Context, releaseAccount func(*auth.Account), account *auth.Account, proxyURL string) (*auth.Account, string) {
	if account != nil && ctx != nil && ctx.Err() != nil {
		if releaseAccount != nil {
			releaseAccount(account)
		}
		return nil, ""
	}
	return account, proxyURL
}

func nextBoundedRetryAccountWithContext(ctx context.Context, releaseAccount func(*auth.Account), exclusions *retryAccountExclusions, selectAccount func(map[int64]bool) (*auth.Account, string)) (*auth.Account, string) {
	if selectAccount == nil {
		return nil, ""
	}
	account, proxyURL := selectAccount(exclusions.ForSelection())
	account, proxyURL = guardRetryAccountContext(ctx, releaseAccount, account, proxyURL)
	if account != nil || !exclusions.ResetTransient() {
		return account, proxyURL
	}
	account, proxyURL = selectAccount(exclusions.ForSelection())
	return guardRetryAccountContext(ctx, releaseAccount, account, proxyURL)
}

// nextContinuousRetryAccount preserves the endpoint's normal bounded account
// selection until a policy-selected failure has marked at least one account as
// recoverable. From that point it keeps polling the pool until an account is
// available or the downstream request is canceled.
func nextContinuousRetryAccount(ctx context.Context, exclusions *retryAccountExclusions, selectAccount func(map[int64]bool) (*auth.Account, string), releaseAccount func(*auth.Account)) (*auth.Account, string) {
	for {
		account, proxyURL := nextBoundedRetryAccountWithContext(ctx, releaseAccount, exclusions, selectAccount)
		if account != nil || exclusions == nil || !exclusions.CanContinueTransientCycle() {
			return account, proxyURL
		}
		if !waitForContinuousPoolRetry(ctx) {
			return nil, ""
		}
	}
}

// retryAllowedByEndpointCap preserves the endpoint's ordinary finite cap, but
// lets an explicitly selected continuous-retry failure cross it. The boolean
// is deliberately separate from the numeric retry budget: a legacy/internal
// -1 budget must not silently opt a media request into the high-risk mode.
func retryAllowedByEndpointCap(attempt, maxAttempts int, continuousSelected bool) bool {
	return continuousSelected || attempt < maxAttempts-1
}

const continuousPoolRetryPollInterval = 5 * time.Second

func waitForContinuousPoolRetry(ctx context.Context) bool {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	if ctx == nil {
		time.Sleep(continuousPoolRetryPollInterval)
		return true
	}
	timer := time.NewTimer(continuousPoolRetryPollInterval)
	defer timer.Stop()
	select {
	case <-timer.C:
		if keepalive := continuousRetryKeepaliveForContext(ctx); keepalive != nil && keepalive.Active() {
			return keepalive.Keepalive() == nil
		}
		return true
	case <-ctx.Done():
		return false
	}
}

// waitForRetryAccountAvailable preserves the scheduler's normal 30-second
// availability wait. Once the request has actually entered unlimited retry,
// it slices that wait at the heartbeat interval so an empty account pool does
// not leave an SSE/WebSocket client idle until the wait expires.
func (h *Handler) waitForRetryAccountAvailable(ctx context.Context, affinityKey string, apiKeyID int64, exclude map[int64]bool, filter auth.AccountFilter, preserveBinding bool, policy auth.DispatchPolicy) (*auth.Account, string) {
	account, proxyURL, _ := h.waitForRetryAccountAvailableWithGuard(ctx, affinityKey, apiKeyID, exclude, filter, preserveBinding, policy)
	return account, proxyURL
}

func (h *Handler) waitForRetryAccountAvailableWithGuard(ctx context.Context, affinityKey string, apiKeyID int64, exclude map[int64]bool, filter auth.AccountFilter, preserveBinding bool, policy auth.DispatchPolicy) (*auth.Account, string, auth.SessionAffinityGuard) {
	// Waiting cannot make a request-local exclusion disappear. Relaxed children
	// detach before this point; strict children still keep their parent, but
	// return to the existing retry/reset policy without a futile 30-second wait.
	if rootKey, related := auth.RelatedSessionRootKey(affinityKey); related {
		owner, _ := h.store.LiveSessionAccountID(rootKey, time.Now())
		if match := backgroundAccountMatchFromContext(ctx); match != nil {
			owner = match.accountID
		}
		if owner > 0 && exclude[owner] {
			return nil, "", auth.SessionAffinityGuard{}
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, "", auth.SessionAffinityGuard{}
	}
	budget := resolveDispatchWaitBudget(ctx, nil)
	waitSlice := budget.waitSlice(time.Now(), dispatchPerAttemptMaxWait)
	if waitSlice <= 0 {
		return nil, "", auth.SessionAffinityGuard{}
	}
	waitStarted := time.Now()
	defer func() { budget.noteWait(time.Since(waitStarted)) }()
	waitForAccount := func(waitCtx context.Context, timeout time.Duration) (*auth.Account, string, auth.SessionAffinityGuard) {
		if preserveBinding {
			return h.store.WaitForContinuationAvailableWithDispatchGuard(waitCtx, affinityKey, timeout, apiKeyID, exclude, filter, policy, auth.SelectionTraceFromContext(ctx))
		}
		return h.store.WaitForSessionAvailableWithDispatchGuard(waitCtx, affinityKey, timeout, apiKeyID, exclude, filter, policy, auth.SelectionTraceFromContext(ctx))
	}
	if !continuousRetryKeepaliveActive(ctx) || continuousRetryKeepaliveInterval <= 0 {
		account, proxyURL, guard := waitForAccount(ctx, waitSlice)
		account, proxyURL = guardRetryAccountContext(ctx, h.store.Release, account, proxyURL)
		if account == nil {
			guard = auth.SessionAffinityGuard{}
		}
		return account, proxyURL, guard
	}

	deadline := time.Now().Add(waitSlice)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 || (ctx != nil && ctx.Err() != nil) {
			return nil, "", auth.SessionAffinityGuard{}
		}
		keepalive := continuousRetryKeepaliveForContext(ctx)
		if keepalive == nil {
			return nil, "", auth.SessionAffinityGuard{}
		}
		step := continuousRetryKeepaliveDelay(keepalive)
		if step <= 0 {
			if keepalive.Keepalive() != nil {
				return nil, "", auth.SessionAffinityGuard{}
			}
			// A heartbeat implementation may be unable to advance its deadline.
			// 心跳无法推进截止时间时使用配置间隔作为下限，避免忙等。
			step = continuousRetryKeepaliveDelay(keepalive)
			if step <= 0 {
				step = continuousRetryKeepaliveInterval
			}
		}
		if step > remaining {
			step = remaining
		}
		waitCtx, cancel := context.WithTimeout(ctx, step)
		// Let the slice context own the heartbeat deadline. The store keeps its
		// normal upper bound, while an immediate no-candidate return remains
		// distinguishable from a real timed wait without elapsed-time guesses.
		account, proxyURL, guard := waitForAccount(waitCtx, dispatchPerAttemptMaxWait)
		waitErr := waitCtx.Err()
		cancel()
		if account != nil && ctx != nil && ctx.Err() != nil {
			h.store.Release(account)
			return nil, "", auth.SessionAffinityGuard{}
		}
		if account != nil || (ctx != nil && ctx.Err() != nil) {
			return account, proxyURL, guard
		}
		if !errors.Is(waitErr, context.DeadlineExceeded) {
			// The scheduler had no candidate and returned immediately. Preserve
			// its existing reset/poll behavior instead of adding an artificial
			// 15-second delay just to emit a heartbeat.
			return nil, "", auth.SessionAffinityGuard{}
		}
		if keepalive.Keepalive() != nil {
			return nil, "", auth.SessionAffinityGuard{}
		}
	}
}

func (h *Handler) nextRetryAccountForSession(ctx context.Context, affinityKey string, apiKeyID int64, exclusions *retryAccountExclusions, filter auth.AccountFilter) (*auth.Account, string) {
	return h.nextRetryAccount(ctx, affinityKey, apiKeyID, exclusions, filter, false, auth.DispatchPolicyStandard)
}

func (h *Handler) nextRetryAccountForSessionWithDispatch(ctx context.Context, affinityKey string, apiKeyID int64, exclusions *retryAccountExclusions, filter auth.AccountFilter, policy auth.DispatchPolicy) (*auth.Account, string) {
	return h.nextRetryAccount(ctx, affinityKey, apiKeyID, exclusions, filter, false, policy)
}

func (h *Handler) nextRetryAccountForSessionWithDispatchGuard(ctx context.Context, affinityKey string, apiKeyID int64, exclusions *retryAccountExclusions, filter auth.AccountFilter, policy auth.DispatchPolicy) (*auth.Account, string, auth.SessionAffinityGuard) {
	return h.nextRetryAccountWithGuard(ctx, affinityKey, apiKeyID, exclusions, filter, false, policy)
}

func (h *Handler) nextRetryAccountForSessionWithGuard(ctx context.Context, affinityKey string, apiKeyID int64, exclusions *retryAccountExclusions, filter auth.AccountFilter) (*auth.Account, string, auth.SessionAffinityGuard) {
	return h.nextRetryAccountWithGuard(ctx, affinityKey, apiKeyID, exclusions, filter, false, auth.DispatchPolicyStandard)
}

func (h *Handler) nextRetryAccountForContinuationWithDispatchGuard(ctx context.Context, affinityKey string, apiKeyID int64, exclusions *retryAccountExclusions, filter auth.AccountFilter, policy auth.DispatchPolicy) (*auth.Account, string, auth.SessionAffinityGuard) {
	return h.nextRetryAccountWithGuard(ctx, affinityKey, apiKeyID, exclusions, filter, true, policy)
}

// Encrypted-content recovery can take the previous account directly, without
// consulting session selection again. Retain its original one-attempt guard.
type guardedEncryptedRetryPreference struct {
	preference      encryptedRetryPreference
	guard           auth.SessionAffinityGuard
	sameAccountOnly bool
}

func (p *guardedEncryptedRetryPreference) prefer(account *auth.Account, proxyURL string, guard auth.SessionAffinityGuard) {
	p.preference.prefer(account, proxyURL)
	p.guard = guard
}

// requireSameAccount pins a pending encrypted-content retry to the rejecting
// account. If that account cannot be re-acquired, the caller must surface the
// original rejection instead of rotating a modified body to another account.
func (p *guardedEncryptedRetryPreference) requireSameAccount() {
	if p.preference.accountID != 0 {
		p.sameAccountOnly = true
	}
}

func (p *guardedEncryptedRetryPreference) blocksAccountRotation() bool {
	return p.sameAccountOnly
}

func (p *guardedEncryptedRetryPreference) take(h *Handler, c *gin.Context, key string, apiKeyID int64, exclusions *retryAccountExclusions, filter auth.AccountFilter, policy auth.DispatchPolicy) (*auth.Account, string, auth.SessionAffinityGuard) {
	guard := p.guard
	p.guard = auth.SessionAffinityGuard{}
	if guard.PreservesExisting() {
		windowKey := key
		inner := filter
		filter = func(a *auth.Account) bool {
			return (inner == nil || inner(a)) && h.store.CanAdmitAccountSession(a, windowKey, time.Now(), selectionTraceForRequest(c))
		}
		key = auth.RelatedSessionAffinityKey(key)
	}
	account, proxyURL := p.preference.take(h, c, key, apiKeyID, exclusions, filter, policy)
	if account == nil {
		return nil, "", auth.SessionAffinityGuard{}
	}
	p.sameAccountOnly = false
	return account, proxyURL, guard
}

func (h *Handler) nextRetryAccount(ctx context.Context, affinityKey string, apiKeyID int64, exclusions *retryAccountExclusions, filter auth.AccountFilter, preserveBinding bool, policy auth.DispatchPolicy) (*auth.Account, string) {
	account, proxyURL, _ := h.nextRetryAccountWithGuard(ctx, affinityKey, apiKeyID, exclusions, filter, preserveBinding, policy)
	return account, proxyURL
}

const maxDispatchOverflowAttempts = 2

func (h *Handler) nextRetryAccountWithGuard(ctx context.Context, affinityKey string, apiKeyID int64, exclusions *retryAccountExclusions, filter auth.AccountFilter, preserveBinding bool, policy auth.DispatchPolicy) (*auth.Account, string, auth.SessionAffinityGuard) {
	if h == nil || h.store == nil {
		return nil, "", auth.SessionAffinityGuard{}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, "", auth.SessionAffinityGuard{}
	}
	budget := resolveDispatchWaitBudget(ctx, exclusions)
	ctx = withDispatchWaitBudget(ctx, budget)
	var request *gin.Context
	if exclusions != nil && exclusions.sessionFailover != nil {
		request = exclusions.sessionFailover.request
		syncDispatchWaitBudgetToRequest(request, budget)
	}
	selectionStarted := time.Now()
	var blocked bool
	ctx, blocked = h.prepareSessionRetryFailover(ctx, affinityKey, exclusions, policy)
	if blocked || ctx.Err() != nil {
		return nil, "", auth.SessionAffinityGuard{}
	}
	if account, proxyURL, handled := h.takeSessionAccountFailover(ctx, affinityKey, apiKeyID, exclusions.ForSelection(), filter, policy); handled {
		return account, proxyURL, auth.SessionAffinityGuard{}
	}
	for {
		if ctx.Err() != nil {
			return nil, "", auth.SessionAffinityGuard{}
		}
		auth.SelectionTraceFromContext(ctx).Reset()
		exclude := exclusions.ForSelection()
		var account *auth.Account
		var stickyProxyURL string
		var guard auth.SessionAffinityGuard
		if preserveBinding {
			account, stickyProxyURL, guard = h.store.NextForContinuationWithDispatchGuard(affinityKey, apiKeyID, exclude, filter, policy, auth.SelectionTraceFromContext(ctx))
		} else {
			account, stickyProxyURL, guard = h.nextAccountForBPSTask(ctx, affinityKey, apiKeyID, exclude, filter, policy)
		}
		if account != nil {
			if ctx.Err() != nil {
				h.store.Release(account)
				return nil, "", auth.SessionAffinityGuard{}
			}
			recordSelectionTraceOverflow(request, ctx, budget, time.Since(selectionStarted))
			return account, stickyProxyURL, guard
		}
		if ctx.Err() != nil {
			return nil, "", auth.SessionAffinityGuard{}
		}
		if replacement, proxyURL, handled := h.retryUnavailableSessionOwner(ctx, affinityKey, apiKeyID, exclusions, filter, policy); handled {
			return replacement, proxyURL, auth.SessionAffinityGuard{}
		}
		if auth.SelectionTraceFromContext(ctx).SessionModelDenied() || h.nativeCapabilityBindingDenied(ctx, affinityKey, preserveBinding) {
			return nil, "", auth.SessionAffinityGuard{}
		}
		if budget.isExhausted() {
			if overflow, proxyURL, overflowGuard, ok := h.tryDispatchConcurrencyOverflow(ctx, request, affinityKey, apiKeyID, exclusions, filter, preserveBinding, policy, budget, selectionStarted); ok {
				return overflow, proxyURL, overflowGuard
			}
			return nil, "", auth.SessionAffinityGuard{}
		}
		h.store.TriggerDispatchStateReconcileAsync()
		account, stickyProxyURL, guard = h.waitForRetryAccountAvailableWithGuard(ctx, affinityKey, apiKeyID, exclude, filter, preserveBinding, policy)
		if account != nil {
			if ctx.Err() != nil {
				h.store.Release(account)
				return nil, "", auth.SessionAffinityGuard{}
			}
			if !preserveBinding {
				h.rememberBPSTaskAccount(ctx, account, policy)
			}
			recordSelectionTraceOverflow(request, ctx, budget, time.Since(selectionStarted))
			return account, stickyProxyURL, guard
		}
		if ctx.Err() != nil {
			return nil, "", auth.SessionAffinityGuard{}
		}
		if overflow, proxyURL, overflowGuard, ok := h.tryDispatchConcurrencyOverflow(ctx, request, affinityKey, apiKeyID, exclusions, filter, preserveBinding, policy, budget, selectionStarted); ok {
			return overflow, proxyURL, overflowGuard
		}
		if budget.isExhausted() {
			return nil, "", auth.SessionAffinityGuard{}
		}
		if !exclusions.ResetSoft() {
			if auth.SelectionTraceFromContext(ctx).SessionModelDenied() {
				return nil, "", auth.SessionAffinityGuard{}
			}
			if exclusions.ResetTransient() {
				log.Printf("可恢复故障已遍历账号池，清空本轮暂态排除并进入下一轮重试")
				continue
			}
			if !exclusions.CanContinueTransientCycle() {
				return nil, "", auth.SessionAffinityGuard{}
			}
			if !waitForContinuousPoolRetryWithinBudget(ctx, budget) {
				return nil, "", auth.SessionAffinityGuard{}
			}
			continue
		}
		log.Printf("首字超时账号池已试完，清空本次请求软排除并进入下一轮重试")
	}
}

func (h *Handler) tryDispatchConcurrencyOverflow(ctx context.Context, request *gin.Context, affinityKey string, apiKeyID int64, exclusions *retryAccountExclusions, filter auth.AccountFilter, preserveBinding bool, policy auth.DispatchPolicy, budget *dispatchWaitBudget, started time.Time) (*auth.Account, string, auth.SessionAffinityGuard, bool) {
	// Only verified sticky continuations on a SIWC owner may use this overflow:
	// unpinned/unverified turn-state requests must never acquire a WHAM
	// continuation override through a post-wait continuation recheck.
	if h == nil || h.store == nil || !preserveBinding || !policy.AllowsSIWCCapacitySpillover() || ctx.Err() != nil {
		return nil, "", auth.SessionAffinityGuard{}, false
	}
	if exclusions != nil && exclusions.overflowAttempts >= maxDispatchOverflowAttempts {
		return nil, "", auth.SessionAffinityGuard{}, false
	}
	trace := auth.SelectionTraceFromContext(ctx)
	ownerID := trace.PinnedAccount()
	if ownerID == 0 {
		if boundID, bound := h.store.SessionAffinityAccountID(affinityKey); bound {
			ownerID = boundID
		} else if sessionOwner, exists := h.store.AccountSessionAccountID(affinityKey, time.Now()); exists {
			ownerID = sessionOwner
		}
	}
	if ownerID <= 0 {
		return nil, "", auth.SessionAffinityGuard{}, false
	}
	if owner := h.store.FindByID(ownerID); owner == nil || !owner.IsSIWC() {
		return nil, "", auth.SessionAffinityGuard{}, false
	}
	exclude := exclusions.ForSelection()
	if exclude != nil && exclude[ownerID] {
		return nil, "", auth.SessionAffinityGuard{}, false
	}
	if ownerAcc, ownerProxy, ownerGuard := h.store.NextForContinuationWithDispatchGuard(affinityKey, apiKeyID, exclude, filter, policy, trace); ownerAcc != nil {
		if ownerAcc.ID() == ownerID {
			return ownerAcc, ownerProxy, ownerGuard, true
		}
		h.store.ReleaseForSessionWithGuard(ownerAcc, affinityKey, ownerGuard)
	}
	account, proxyURL, guard := h.store.NextSIWCOverflowAccount(affinityKey, ownerID, apiKeyID, exclude, filter, policy, trace)
	if account == nil {
		return nil, "", auth.SessionAffinityGuard{}, false
	}
	if exclusions != nil {
		exclusions.overflowAttempts++
	}
	waitMS := max(time.Since(started).Milliseconds(), budget.totalWaitMS())
	recordRequestOverflow(request, waitMS, "concurrency_timeout")
	if trace != nil {
		trace.SetOverflowReason("")
	}
	return account, proxyURL, guard, true
}

func isFirstTokenTimeoutOutcome(outcome streamOutcome) bool {
	return outcome.failureKind == "timeout"
}
