package proxy

import (
	"context"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
)

// Session admission (window grants and committed continuity) always belongs
// to the durable owner. Execution, usage and response IDs belong to the borrower.
func (h *Handler) checkResponseSessionAdmission(c *gin.Context, body []byte, account *auth.Account, key string, prior int64, guard auth.SessionAffinityGuard) (promptSessionCreationLimitStatus, bool) {
	executor := account
	if c != nil && c.Request != nil {
		if s := responseIdentityFrom(c.Request.Context()); s != nil && s.nativeReplayOwner > 0 {
			owner := account.ID()
			if guard.PreservesExisting() {
				owner = guard.PreservedAccountID()
			}
			if account.IsRelayStyle() || owner != s.nativeReplayOwner || (s.nativeReplayOpaque && (s.incoming == nil || account.ID() != s.incoming.AccountID || !nativeCapabilityActiveForRequest(c.Request.Context()))) {
				failure := sessionContinuityError("owner_conflict")
				return promptSessionCreationLimitStatus{AdmissionError: failure.Message, AdmissionCode: failure.Code}, true
			}
		}
	}
	if guard.PreservesExisting() && guard.PreservedAccountID() != account.ID() {
		borrower := account
		account = h.store.FindByID(guard.PreservedAccountID())
		if account == nil {
			failure := sessionContinuityError("owner_conflict")
			return promptSessionCreationLimitStatus{AdmissionError: failure.Message, AdmissionCode: failure.Code}, true
		}
		if c != nil && c.Request != nil && nativeCapabilityActiveForRequest(c.Request.Context()) {
			status, blocked := h.admitNativeCapabilityBorrower(c, body, account, borrower, key, prior)
			if !blocked {
				bindNativeResponseAttempt(c, account, borrower)
			}
			return status, blocked
		}
	}
	status, blocked := h.checkPromptSessionCreationLimitForSelectedAccountAdmission(c, body, account, key, prior)
	if !blocked {
		bindNativeResponseAttempt(c, account, executor)
	}
	return status, blocked
}

// The owner, not the temporary executor, accounts for this conversation.
// Recheck at admission because selection may have waited for a free slot.
func (h *Handler) admitNativeCapabilityBorrower(c *gin.Context, body []byte, owner, borrower *auth.Account, key string, prior int64) (promptSessionCreationLimitStatus, bool) {
	ctx := c.Request.Context()
	now := time.Now()
	keyID := requestAPIKeyID(c)
	if !borrower.CodexNativeCapabilityEligible(now) || !borrower.AllowsAPIKey(keyID) || !h.store.APIKeyAllowsAccount(keyID, borrower) ||
		!owner.AllowsAPIKey(keyID) || !h.store.APIKeyAllowsAccount(keyID, owner) || owner.SessionAccountFailoverReason() != "" {
		return promptSessionCreationLimitStatus{AdmissionError: dispatchPublicMessage, AdmissionCode: api.ErrCodeServiceUnavailable}, true
	}
	if current, found := h.store.LiveSessionAccountID(key, now); found && current != owner.ID() {
		failure := sessionContinuityError("owner_conflict")
		return promptSessionCreationLimitStatus{AdmissionError: failure.Message, AdmissionCode: failure.Code}, true
	}
	if epoch := outboundEpochFromContext(ctx); epoch != nil {
		// A rate limit immediately after a migration must not transfer
		// that migration's identity or mutate its durable generation.
		if state := continuityRequest(c); epoch.temporary && state != nil {
			h.attachSessionOutboundEpoch(c, state.Key, state.Record)
			ctx = c.Request.Context()
			epoch = outboundEpochFromContext(ctx)
		}
		if epoch == nil || epoch.temporary || validateSessionOutboundEpoch(ctx, owner) != nil {
			failure := sessionContinuityError("owner_conflict")
			return promptSessionCreationLimitStatus{AdmissionError: failure.Message, AdmissionCode: failure.Code}, true
		}
		local := *epoch
		local.temporary = true
		local.record.AccountID, local.record.UpstreamMode = borrower.ID(), "native"
		local.upstreamAccount = borrower.EffectiveAccountID()
		c.Request = c.Request.WithContext(context.WithValue(ctx, sessionOutboundEpochContextKey{}, &local))
	}
	// A persisted root may outlive its idle window. Reserve the owner's
	// window only after selecting an eligible borrower, never on failed waits.
	limits := owner.SessionCapacityLimits()
	if limits.Enabled && !h.store.AdmitAccountSession(owner, key, now, selectionTraceForRequest(c)) {
		return promptSessionCreationLimitStatus{AdmissionCode: api.ErrCodeAccountSessionCapacity, AdmissionError: accountSessionCapacityExceededMessage}, true
	}
	status, blocked := h.checkPromptSessionCreationLimitForSelectedAccountAdmission(c, body, owner, key, prior)
	if blocked && limits.Enabled && prior != owner.ID() {
		h.store.RemoveAccountSession(owner.ID(), key)
	}
	return status, blocked
}

func (h *Handler) releaseRejectedResponseSession(account *auth.Account, key string, prior int64, guard auth.SessionAffinityGuard) {
	if guard.PreservesExisting() {
		h.store.Release(account)
		return
	}
	h.releaseSelectedAccountAfterPromptSessionRejection(account, key, prior)
}

func (h *Handler) unbindResponseSessionAffinity(key string, account *auth.Account, guard auth.SessionAffinityGuard) {
	if !guard.PreservesExisting() {
		h.store.UnbindSessionAffinity(key, account.ID())
	}
}

func (h *Handler) applyResponseSessionFailureAffinity(key string, account *auth.Account, disposition sessionFailureDisposition, guard auth.SessionAffinityGuard) {
	if !guard.PreservesExisting() {
		h.applySessionFailureAffinity(key, account, disposition)
	}
}

// Only a connected request on its durable account can reserve a buffered slot.
func (h *Handler) releaseResponseAccountSlot(c *gin.Context, account *auth.Account, key string, guard auth.SessionAffinityGuard) {
	if guard.PreservesExisting() || c != nil && c.Request != nil && c.Request.Context().Err() != nil {
		h.store.Release(account)
		return
	}
	h.store.ReleaseForSession(account, key)
}
