package proxy

import (
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
)

// Session admission (window grants and committed continuity) always belongs
// to the durable owner. Execution, usage and response IDs belong to the borrower.
func (h *Handler) checkResponseSessionAdmission(c *gin.Context, body []byte, account *auth.Account, key string, prior int64, guard auth.SessionAffinityGuard) (promptSessionCreationLimitStatus, bool) {
	if guard.PreservesExisting() && guard.PreservedAccountID() != account.ID() {
		account = h.store.FindByID(guard.PreservedAccountID())
		if account == nil {
			failure := sessionContinuityError("owner_conflict")
			return promptSessionCreationLimitStatus{AdmissionError: failure.Message, AdmissionCode: failure.Code}, true
		}
	}
	return h.checkPromptSessionCreationLimitForSelectedAccountAdmission(c, body, account, key, prior)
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
