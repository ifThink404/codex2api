package proxy

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

type siwcCapacityAdmissionDiagnostic struct {
	OriginalAccountID     int64                    `json:"original_account_id"`
	SelectedAccountID     int64                    `json:"selected_account_id"`
	ObservedRootAccountID int64                    `json:"observed_root_account_id,omitempty"`
	AdmittedAccountID     int64                    `json:"admitted_account_id,omitempty"`
	PreservedAccountID    int64                    `json:"preserved_account_id,omitempty"`
	Attempts              int                      `json:"attempts"`
	WaitMS                int64                    `json:"wait_ms"`
	Result                string                   `json:"result"`
	Agent                 *auth.SIWCAgentSelection `json:"agent,omitempty"`
	LastRejectedCapacity  *auth.SIWCQueueCapacity  `json:"last_rejected_capacity,omitempty"`
}

type siwcCapacityAdmissionKey struct{}

// A caller can supply the full transcript even after its cached copy expires.
// Compare against a prefix snapshot already copied safely under the pool lock.
func siwcLiveInputMatchesSnapshot(ctx context.Context, hashes [][32]byte, evidence []siwcItemEvidence, body []byte) bool {
	if len(hashes) == 0 {
		return false
	}
	input, err := siwcInputItems(body)
	if err != nil || len(input) < len(hashes) {
		return false
	}
	input, err = siwcNormalizeReplayItems(input, true, nil, nil, preserveEncryptedItems(ctx))
	return err == nil && siwcMatchesPrefix(input, hashes, evidence)
}

func siwcHasCompleteCachedHistory(ctx context.Context, owner, previous string) bool {
	if owner == "" || previous == "" {
		return false
	}
	cached := lookupSIWCHistory(ctx, owner, previous, true)
	_, valid := swReplayMetadata(cached, preserveEncryptedItems(ctx))
	return valid
}

// When a temporary borrower produced previous_response_id on a live WS socket
// and its cached transcript is unavailable, route that live-only delta turn to
// the producing borrower while preserving the durable session owner's affinity.
func (h *Handler) takeSIWCLiveContinuationProducer(
	c *gin.Context,
	body []byte,
	affinityKey string,
	durableOwnerID int64,
	previousResponseAffinity responseAccountAffinity,
	previousResponseAffinityFound bool,
	apiKeyID int64,
	exclude map[int64]bool,
	filter auth.AccountFilter,
	policy auth.DispatchPolicy,
) (*auth.Account, string, auth.SessionAffinityGuard) {
	if h == nil || h.store == nil || c == nil || c.Request == nil || !previousResponseAffinityFound ||
		previousResponseAffinity.UpstreamType != auth.UpstreamSIWC || previousResponseAffinity.AccountID <= 0 {
		return nil, "", auth.SessionAffinityGuard{}
	}
	previous := strings.TrimSpace(gjson.GetBytes(body, "previous_response_id").String())
	if previous == "" {
		return nil, "", auth.SessionAffinityGuard{}
	}
	ctx := c.Request.Context()
	binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if binding == nil || binding.executor == nil {
		return nil, "", auth.SessionAffinityGuard{}
	}
	if durableOwnerID == 0 {
		if boundID, bound := h.store.SessionAffinityAccountID(affinityKey); bound && boundID > 0 {
			durableOwnerID = boundID
		}
	}
	if durableOwnerID == 0 || durableOwnerID == previousResponseAffinity.AccountID {
		return nil, "", auth.SessionAffinityGuard{}
	}
	if siwcHasCompleteCachedHistory(ctx, binding.owner, previous) {
		return nil, "", auth.SessionAffinityGuard{}
	}
	e := binding.executor
	ref := siwcReferenceKey(binding.owner, previousResponseAffinity.AccountID, previous)
	e.mu.Lock()
	p := e.connections[e.responseConnections[ref]]
	hasLive := p != nil && p.connected.Load()
	e.mu.Unlock()
	if !hasLive {
		return nil, "", auth.SessionAffinityGuard{}
	}
	now := time.Now()
	inner := filter
	producerFilter := func(a *auth.Account) bool {
		return (inner == nil || inner(a)) && h.store.CanAdmitAccountSession(a, affinityKey, now, selectionTraceForRequest(c))
	}
	account := h.store.TakePreferredAccountWithDispatch(previousResponseAffinity.AccountID, apiKeyID, exclude, producerFilter, policy, selectionTraceForRequest(c))
	if account == nil {
		return nil, "", auth.SessionAffinityGuard{}
	}
	return account, account.GetProxyURL(), auth.PreserveSessionAffinity(durableOwnerID)
}

// A previous ID may name history retained only on the producer's live socket.
// A delta is then insufficient to restart on another account or registration.
func siwcCapacityContinuation(ctx context.Context, body []byte, producer int64, lease *auth.SIWCAgentLease, moved bool) (restart bool, err error) {
	if !moved && (lease == nil || !lease.Changed) {
		return false, nil
	}
	previous := strings.TrimSpace(gjson.GetBytes(body, "previous_response_id").String())
	if previous == "" {
		return false, nil
	}
	binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if !siwcAllowsMissingHistory(ctx) {
		_, bound := ctx.Value(encryptedInputPolicyKey{}).(encryptedInputPolicy)
		if (bound || preserveEncryptedItems(ctx)) && binding != nil && siwcHasCompleteCachedHistory(ctx, binding.owner, previous) {
			return false, nil
		}
		return false, siwcContextUnavailable()
	}
	liveFound := false
	var liveHashes [][32]byte
	var liveEvidence []siwcItemEvidence
	if binding != nil && binding.executor != nil && producer > 0 {
		e := binding.executor
		ref := siwcReferenceKey(binding.owner, producer, previous)
		e.mu.Lock()
		p := e.connections[e.responseConnections[ref]]
		if p != nil && p.connected.Load() && (moved || lease != nil && p.registrationID != lease.RegistrationID) {
			liveFound = true
			// Snapshot prefix evidence only while the idle socket is protected
			// by e.mu so concurrent eviction/reclaim cannot race with p.lease.
			if p.active == 0 {
				select {
				case <-p.lease:
					if p.lastID == previous {
						liveHashes = append(liveHashes, p.hashes...)
						liveEvidence = append(liveEvidence, p.evidence...)
					}
					p.lease <- struct{}{}
				default:
				}
			}
		}
		e.mu.Unlock()
	}
	if !liveFound && siwcReadableRestartInput(gjson.GetBytes(body, "input")) {
		return moved, nil
	}
	// Complete authenticated history can be replayed even with empty input.
	// Verify the count before authorizing execution; a miss, eviction or a
	// corrupt envelope must not produce a new conversation from an ID alone.
	if binding != nil && siwcHasCompleteCachedHistory(ctx, binding.owner, previous) {
		return false, nil
	}
	if liveFound && siwcLiveInputMatchesSnapshot(ctx, liveHashes, liveEvidence, body) {
		return moved, nil
	}
	return false, siwcContextUnavailable()
}

func siwcReadableRestartInput(input gjson.Result) bool {
	if input.Type == gjson.String {
		return strings.TrimSpace(input.String()) != ""
	}
	if !input.IsArray() {
		return false
	}
	readable := false
	input.ForEach(func(_, item gjson.Result) bool {
		switch item.Get("role").String() {
		case "user", "assistant", "developer", "system":
			content := item.Get("content")
			readable = content.Type == gjson.String && strings.TrimSpace(content.String()) != "" || content.Get("#(text!=\"\").text").String() != ""
		}
		return !readable
	})
	return readable
}

// Capacity races are local admission failures: no upstream payload has been
// sent. Try another eligible account without spending the upstream retry budget
// or penalizing the account. Every failed preparation releases its outer slot.
func (h *Handler) prepareSIWCCapacityAdmission(c *gin.Context, account **auth.Account, proxyURL *string, guard *auth.SessionAffinityGuard, affinityKey string, body []byte, model string, apiKeyID int64, exclude map[int64]bool, filter auth.AccountFilter, policy auth.DispatchPolicy, previousProducer ...int64) (func(), error) {
	original := *account
	ctx := c.Request.Context()
	if !auth.SIWCCapacitySpillover(ctx) || siwcHandshakeRecovery(ctx) != nil || !requestUsesSIWC(ctx, original, model) {
		release, err := h.prepareSIWCSelectedAdmission(c, original, body, model, apiKeyID, exclude, filter, policy)
		if original != nil {
			var admitted, preserved int64
			if err == nil {
				admitted = original.ID()
			}
			if guard != nil {
				preserved = guard.PreservedAccountID()
			}
			recordUsageCapacityAdmission(c, original.ID(), admitted, preserved)
		}
		return release, err
	}
	durableOwnerID := int64(0)
	if guard != nil && guard.PreservesExisting() {
		durableOwnerID = guard.PreservedAccountID()
	} else if boundID, bound := h.store.SessionAffinityAccountID(affinityKey); bound && boundID > 0 {
		durableOwnerID = boundID
	} else if state := usageRequestDiagnosticState(c); state != nil && state.RootAccountID > 0 {
		durableOwnerID = state.RootAccountID
	}
	producerID := durableOwnerID
	if producerID == 0 {
		producerID = original.ID()
	}
	if len(previousProducer) > 0 && previousProducer[0] > 0 {
		producerID = previousProducer[0]
	}
	started := time.Now()
	diagnostic := siwcCapacityAdmissionDiagnostic{OriginalAccountID: original.ID(), Result: "unavailable"}
	defer func() {
		diagnostic.WaitMS = time.Since(started).Milliseconds()
		diagnostic.SelectedAccountID = (*account).ID()
		if guard != nil {
			diagnostic.PreservedAccountID = guard.PreservedAccountID()
		}
		diagnostic.ObservedRootAccountID = recordUsageCapacityAdmission(c, diagnostic.OriginalAccountID, diagnostic.AdmittedAccountID, diagnostic.PreservedAccountID)
		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), siwcCapacityAdmissionKey{}, &diagnostic))
		siwcDiagnosticObserver(c.Request.Context()).update(func(d *UpstreamTransportDiagnostic) { d.CapacityAdmission = &diagnostic })
	}()
	budget := currentDispatchWaitMax()
	if budget <= 0 {
		budget = time.Millisecond
	}
	deadline := time.Now().Add(min(budget, 30*time.Second))
	var rejected map[int64]bool // only allocate if the initial acquisition races
	overflows := 0
	eligible := func(a *auth.Account) bool { return requestUsesSIWC(ctx, a, model) && (filter == nil || filter(a)) }
	selectAlternative := func() bool {
		for {
			if ctx.Err() != nil || time.Now().After(deadline) {
				return false
			}
			var candidate *auth.Account
			if durableOwnerID == 0 {
				candidate = h.store.NextSIWCFreshCapacityAlternative(affinityKey, apiKeyID, rejected, eligible, policy, selectionTraceForRequest(c))
			} else {
				candidate = h.store.NextSIWCCapacityAlternative(affinityKey, apiKeyID, rejected, eligible, policy, selectionTraceForRequest(c))
			}
			if candidate != nil {
				*account, *proxyURL = candidate, candidate.GetProxyURL()
				if guard != nil {
					*guard = auth.SessionAffinityGuard{}
					if durableOwnerID > 0 && candidate.ID() != durableOwnerID {
						*guard = auth.PreserveSessionAffinity(durableOwnerID)
					}
				}
				return true
			}
			// No free account anywhere. Back off instead of repeatedly waking on
			// unrelated global broadcasts; no parent/child lease is held here.
			timer := time.NewTimer(min(100*time.Millisecond, time.Until(deadline)))
			select {
			case <-ctx.Done():
				timer.Stop()
				return false
			case <-timer.C:
			}
			clear(rejected)
			for id, blocked := range exclude {
				rejected[id] = blocked
			}
		}
	}
	// A cooling, disabled or fenced durable root must not enter the admission
	// queue at all: overflow immediately (0ms) while keeping its durable affinity.
	if durableOwnerID > 0 && (*account).ID() == durableOwnerID {
		if _, reason := h.store.SIWCRootOverflowState(affinityKey, durableOwnerID, apiKeyID, filter, policy); reason != "" {
			h.store.Release(*account)
			rejected = make(map[int64]bool, len(exclude)+1)
			for id, blocked := range exclude {
				rejected[id] = blocked
			}
			rejected[durableOwnerID] = true
			overflows++
			recordRequestOverflow(c, 0, reason)
			if !selectAlternative() {
				if ctx.Err() != nil {
					return func() {}, ctx.Err()
				}
				return func() {}, &Error{HTTPStatus: 503, Type: ErrorTypeServerError, Code: "session_capacity_busy", Message: "当前可用执行资源均繁忙，请稍后重试", Cause: auth.ErrSIWCAgentBusy}
			}
		}
	}
	for {
		diagnostic.Attempts++
		attemptStarted := time.Now()
		restoreCtx := func(bool) {}
		if durableOwnerID > 0 && (*account).ID() == durableOwnerID {
			origCtx := c.Request.Context()
			c.Request = c.Request.WithContext(context.WithValue(origCtx, siwcAdmissionMaxWaitKey{}, budget))
			restoreCtx = func(success bool) {
				if success {
					c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), siwcAdmissionMaxWaitKey{}, time.Duration(-1)))
				} else {
					c.Request = c.Request.WithContext(origCtx)
				}
			}
		}
		release, err := h.prepareSIWCSelectedAdmission(c, *account, body, model, apiKeyID, exclude, filter, policy)
		restoreCtx(err == nil)
		if err == nil {
			admittedCtx := c.Request.Context()
			lease := auth.SIWCAgentFromContext(admittedCtx)
			moved := (*account).ID() != producerID
			restart, historyErr := siwcCapacityContinuation(admittedCtx, body, producerID, lease, moved)
			if historyErr != nil {
				release()
				if durableOwnerID == 0 {
					h.store.RemoveAccountSession((*account).ID(), affinityKey)
				}
				h.store.Release(*account)
				diagnostic.Result = "history_unavailable"
				return func() {}, historyErr
			}
			if binding, _ := admittedCtx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
				if !moved && len(previousProducer) > 0 && previousProducer[0] > 0 {
					// The request is continuing directly on previous_response_id's
					// actual producer (for example a temporary borrower's live WS
					// socket while A remains the durable session owner). Align
					// binding.accountID to that producer so executeAttempt does
					// not misclassify this live continuation as an account move.
					binding.accountID.Store(producerID)
				} else if moved && producerID > 0 && strings.TrimSpace(gjson.GetBytes(body, "previous_response_id").String()) != "" {
					// Seed the original owner on a first-attempt ID continuation
					// overflow so executeAttempt runs prepareSIWCPortableHistory
					// instead of forwarding a dangling previous_response_id.
					// Full-input turns have no dangling ID and must keep their
					// shared prompt-cache hints (changed=false).
					binding.accountID.CompareAndSwap(0, producerID)
				}
			}
			if current, _ := admittedCtx.Value(siwcLossyContinuationKey{}).(bool); current != restart {
				c.Request = c.Request.WithContext(context.WithValue(admittedCtx, siwcLossyContinuationKey{}, restart))
			}
			diagnostic.Result = "acquired"
			diagnostic.AdmittedAccountID = (*account).ID()
			if lease != nil {
				selection := lease.SIWCAgentSelection
				selection.Label = ""
				diagnostic.Agent = &selection
			}
			return release, nil
		}
		if durableOwnerID == 0 {
			h.store.RemoveAccountSession((*account).ID(), affinityKey)
		}
		busyErr := errors.Is(err, auth.ErrSIWCAgentBusy) || errors.Is(err, auth.ErrRequestInterval) || isSIWCSessionBusy(err)
		if !busyErr || ctx.Err() != nil || overflows >= maxDispatchOverflowAttempts {
			return release, err
		}
		if durableOwnerID > 0 && (*account).ID() == durableOwnerID {
			recordRequestOverflow(c, time.Since(attemptStarted).Milliseconds(), "concurrency_timeout")
		}
		overflows++
		if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
			diagnostic.LastRejectedCapacity = (*account).SIWCQueueCapacitySnapshot(ctx, binding.owner, binding.session, "", model)
		}
		if rejected == nil {
			rejected = make(map[int64]bool, len(exclude)+8)
			for id, blocked := range exclude {
				rejected[id] = blocked
			}
		}
		rejected[(*account).ID()] = true
		if !selectAlternative() {
			if ctx.Err() != nil {
				return func() {}, ctx.Err()
			}
			return func() {}, &Error{HTTPStatus: 503, Type: ErrorTypeServerError, Code: "session_capacity_busy", Message: "当前可用执行资源均繁忙，请稍后重试", Cause: auth.ErrSIWCAgentBusy}
		}
	}
}
