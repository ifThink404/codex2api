package auth

import (
	"context"
	"sync/atomic"
	"time"
)

func (s *Store) NextForContinuationWithDispatchGuard(key string, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy, traces ...*SelectionTrace) (*Account, string, SessionAffinityGuard) {
	return s.nextForSessionWithFilter(key, apiKeyID, exclude, filter, true, policy, traces...)
}

func (s *Store) WaitForContinuationAvailableWithDispatchGuard(ctx context.Context, key string, timeout time.Duration, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy, traces ...*SelectionTrace) (*Account, string, SessionAffinityGuard) {
	return s.waitForSessionAvailableWithFilter(ctx, key, timeout, apiKeyID, exclude, filter, true, policy, traces...)
}

// PreserveSessionAffinity keeps a temporary capacity overflow from moving the
// durable root back and forth as overlapping requests complete out of order.
func PreserveSessionAffinity(accountID int64) SessionAffinityGuard {
	return SessionAffinityGuard{preserveAccountID: accountID}
}

// PreservedAccountID identifies the durable owner of a temporary selection.
func (g SessionAffinityGuard) PreservedAccountID() int64 { return g.preserveAccountID }

// Reselect before sending any upstream payload, using the same session-admission
// checks as first selection. The caller supplies the original authorization filters.
func (s *Store) NextSIWCCapacityAlternative(key string, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy, traces ...*SelectionTrace) *Account {
	if s == nil || !policy.AllowsSIWCCapacitySpillover() {
		return nil
	}
	return s.nextSIWCBorrower(key, apiKeyID, exclude, filter, policy, 0, traces...)
}

// NextSIWCFreshCapacityAlternative reselects a fresh durable owner when an
// unbound session's initial child admission is busy before any upstream send.
// Unlike nextSIWCBorrower, it admits the replacement account's session window.
func (s *Store) NextSIWCFreshCapacityAlternative(key string, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy, traces ...*SelectionTrace) *Account {
	if s == nil || !policy.AllowsSIWCCapacitySpillover() {
		return nil
	}
	eligible := func(a *Account) bool {
		return a.IsSIWC() && (policy.siwc.applies == nil || policy.siwc.applies(a)) && (filter == nil || filter(a))
	}
	return s.nextCapacityAdmittedFreshAccount(key, apiKeyID, exclude, eligible, policy, time.Now(), traces...)
}

// Check the borrower's window policy without publishing a second owner for
// the original session. Its outer execution slot accounts for the temporary use.
func (s *Store) nextSIWCBorrower(key string, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy, ownerID int64, traces ...*SelectionTrace) *Account {
	now := time.Now()
	eligible := func(a *Account) bool {
		return a.ID() != ownerID && a.IsSIWC() && (policy.siwc.applies == nil || policy.siwc.applies(a)) &&
			(filter == nil || filter(a)) && s.CanAdmitAccountSession(a, key, now, traces...)
	}
	return s.nextAccountForFreshAffinityWithDispatch(key, apiKeyID, exclude, eligible, policy, traces...)
}

func (s *Store) nextForSessionWithFilter(key string, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, preserveBinding bool, policy DispatchPolicy, traces ...*SelectionTrace) (*Account, string, SessionAffinityGuard) {
	account, proxy, guard := s.nextForSessionWithFilterStrict(key, apiKeyID, exclude, filter, preserveBinding, policy, traces...)
	trace := selectionTrace(traces)
	if account != nil || s == nil || key == "" || !policy.AllowsSIWCCapacitySpillover() || trace.SessionModelDenied() {
		return account, proxy, guard
	}

	pinnedOwner := trace.PinnedAccount()
	owner := s.boundSIWCSpilloverOwner(key, pinnedOwner, policy)
	if owner == nil || !trace.CheckSessionModel(owner) || !s.CanAdmitAccountSession(owner, key, time.Now(), traces...) {
		return nil, "", guard
	}
	if reason := s.siwcRootUnavailableReason(owner, apiKeyID, exclude, filter, policy); reason != "" {
		if exclude != nil && exclude[owner.ID()] {
			return nil, "", guard
		}
		fallback := s.nextSIWCBorrower(key, apiKeyID, exclude, filter, policy, owner.ID(), traces...)
		if fallback == nil {
			return nil, "", guard
		}
		selectionTrace(traces).SetOverflowReason(reason)
		selectionTrace(traces).Bind(owner.ID())
		return fallback, fallback.GetProxyURL(), PreserveSessionAffinity(owner.ID())
	}
	// Recheck this owner through the exact selection gates. A freed slot goes
	// straight back to the owner. A denial by any non-capacity gate stays final.
	slotKey, related := RelatedSessionRootKey(key)
	var allowance int64
	if pinnedOwner > 0 || isProtectedRelatedSessionKey(key) {
		slotKey = key
		if related && pinnedOwner == 0 {
			allowance = 1
		}
	}
	picked, busy := s.takeByIDModeWithCapacity(owner.ID(), apiKeyID, exclude, filter, preserveBinding, slotKey, policy, allowance, traces...)
	if picked != nil {
		if s.admitSelectedAccountSession(picked, key, time.Now(), traces...) {
			return picked, picked.GetProxyURL(), SessionAffinityGuard{}
		}
		return nil, "", guard
	}
	if !busy {
		return nil, "", guard
	}
	fallback, proxyURL, fallbackGuard := s.siwcCapacityFallback(key, owner, apiKeyID, exclude, filter, policy, traces...)
	if fallback != nil {
		selectionTrace(traces).SetOverflowReason("concurrency_timeout")
	}
	return fallback, proxyURL, fallbackGuard
}

// SIWCOverflowReasonForFailure maps terminal account states to operator-facing
// overflow categories: cooldown (quota/model/7d/siwc_usage_limit) vs disabled
// (paused/disabled/banned/credential/scope/egress fences).
func SIWCOverflowReasonForFailure(failure string) string {
	switch failure {
	case "":
		return ""
	case "account_usage_exhausted", "account_spark_usage_exhausted", "account_cooldown", "model_cooldown":
		return "cooldown"
	case "concurrency_exhausted", "account_dispatch_limit", "siwc_agent_concurrency_exhausted", "request_interval_exhausted":
		return "concurrency_timeout"
	default:
		return "disabled"
	}
}

func (s *Store) siwcRootUnavailableReason(owner *Account, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy) string {
	if s == nil || owner == nil {
		return ""
	}
	if exclude != nil && exclude[owner.ID()] {
		return ""
	}
	failure := s.SessionDispatchFailure(owner, apiKeyID, policy.Model(), policy)
	if failure == "account_usage_exhausted" && owner.UsageLimitContinuationEligible() {
		failure = ""
	}
	if failure != "" {
		return SIWCOverflowReasonForFailure(failure)
	}
	return ""
}

// SIWCRootOverflowState reports whether the session's durable SIWC owner is
// currently cooling or unavailable and should overflow without queueing.
func (s *Store) SIWCRootOverflowState(key string, pinned, apiKeyID int64, filter AccountFilter, policy DispatchPolicy) (int64, string) {
	owner := s.boundSIWCSpilloverOwner(key, pinned, policy)
	if owner == nil {
		return 0, ""
	}
	return owner.ID(), s.siwcRootUnavailableReason(owner, apiKeyID, nil, filter, policy)
}

// NextSIWCOverflowAccount selects a healthy temporary borrower when the durable
// root owner's short wait budget expires under concurrency pressure.
func (s *Store) NextSIWCOverflowAccount(key string, ownerID, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy, traces ...*SelectionTrace) (*Account, string, SessionAffinityGuard) {
	if s == nil || key == "" || ownerID <= 0 || !policy.AllowsSIWCCapacitySpillover() {
		return nil, "", SessionAffinityGuard{}
	}
	fallback := s.nextSIWCBorrower(key, apiKeyID, exclude, filter, policy, ownerID, traces...)
	if fallback == nil {
		return nil, "", SessionAffinityGuard{}
	}
	selectionTrace(traces).SetOverflowReason("concurrency_timeout")
	selectionTrace(traces).Bind(ownerID)
	return fallback, fallback.GetProxyURL(), PreserveSessionAffinity(ownerID)
}

func (s *Store) boundSIWCSpilloverOwner(key string, pinned int64, policy DispatchPolicy) *Account {
	if s == nil || key == "" || !policy.AllowsSIWCCapacitySpillover() {
		return nil
	}
	if pinned == 0 {
		var found bool
		pinned, found = s.LiveSessionAccountID(key, time.Now())
		if !found {
			return nil
		}
	}
	return s.siwcSpilloverOwner(pinned, policy)
}

func (s *Store) siwcSpilloverOwner(id int64, policy DispatchPolicy) *Account {
	if !policy.AllowsSIWCCapacitySpillover() {
		return nil
	}
	owner := s.FindByID(id)
	if owner == nil || !owner.IsSIWC() || policy.siwc.applies != nil && !policy.siwc.applies(owner) {
		return nil
	}
	return owner
}

func (s *Store) hasSIWCContinuationCapacityCandidate(key string, pinned, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy, traces ...*SelectionTrace) bool {
	owner := s.boundSIWCSpilloverOwner(key, pinned, policy)
	if owner == nil || !selectionTrace(traces).CheckSessionModel(owner) || !s.accountMatchesSelectionConstraints(owner.ID(), apiKeyID, exclude, filter, policy) {
		return false
	}
	if failure := s.SessionDispatchFailure(owner, apiKeyID, policy.Model(), policy); failure != "" && !(failure == "account_usage_exhausted" && owner.UsageLimitContinuationEligible()) {
		return false
	}
	r := policy.siwc
	if owner.SIWCOwnerCapacity(r.owner, r.session, r.previous, policy.Model(), r.parentSession) == SIWCOwnerParentFull {
		return true
	}
	// A healthy owner whose outer scheduler slots are full is a short-wait
	// concurrency candidate; cooling/disabled owners already returned above.
	maxConcurrency := atomic.LoadInt64(&s.maxConcurrency)
	_, _, limit, _, available := owner.fastSchedulerSnapshotForPolicy(maxConcurrency, time.Now(), policy)
	return limit > 0 && !available
}

func (s *Store) siwcCapacityFallback(key string, owner *Account, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy, traces ...*SelectionTrace) (*Account, string, SessionAffinityGuard) {
	r := policy.siwc
	if owner.SIWCOwnerCapacity(r.owner, r.session, r.previous, policy.Model(), r.parentSession) == SIWCOwnerIneligible {
		return nil, "", SessionAffinityGuard{}
	}
	ownerID := owner.ID()
	selectionTrace(traces).Bind(ownerID)
	fallback := s.nextSIWCBorrower(key, apiKeyID, exclude, filter, policy, ownerID, traces...)
	if fallback == nil {
		return nil, "", SessionAffinityGuard{}
	}
	return fallback, fallback.GetProxyURL(), PreserveSessionAffinity(ownerID)
}

// Only a capability-specific denial can borrow on a healthy SIWC root.
// The caller has already resolved a live owner and checked its model. Do
// not repeat the window scan or cross-process affinity lookup here.
func (s *Store) canBorrowNativeCapability(owner *Account, apiKeyID int64, policy DispatchPolicy, now time.Time) bool {
	return owner != nil && !owner.CodexNativeCapabilityEligible(now) &&
		owner.CodexRouteAllows("siwc", policy.Model(), false) && owner.SessionAccountFailoverReason() == "" &&
		owner.AllowsAPIKey(apiKeyID) && s.APIKeyAllowsAccount(apiKeyID, owner)
}

func (s *Store) borrowNativeCapability(owner *Account, key string, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy, traces ...*SelectionTrace) (*Account, string, SessionAffinityGuard) {
	id := owner.ID()
	now := time.Now()
	selectionTrace(traces).Bind(id)
	if !s.CanAdmitAccountSession(owner, key, now, traces...) {
		selectionTrace(traces).Reject("session_capacity_exhausted")
		return nil, "", SessionAffinityGuard{}
	}
	allowed := func(a *Account) bool {
		return a.CodexNativeCapabilityEligible(now) && a.SupportsCodexModel(policy.Model()) && (filter == nil || filter(a))
	}
	borrower := s.nextSIWCBorrower(key, apiKeyID, exclude, allowed, policy, id, traces...)
	if borrower == nil {
		return nil, "", SessionAffinityGuard{}
	}
	return borrower, borrower.GetProxyURL(), PreserveSessionAffinity(id)
}
