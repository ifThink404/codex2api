package proxy

import (
	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const relaxedSIWCCapacityReason = "passive_parent_execution_capacity_full"

func relaxedSIWCParentAtCapacity(c *gin.Context, parent *auth.Account, session string, related bool, body []byte, prior string) bool {
	if parent == nil || !parent.IsSIWC() {
		return false
	}
	model := gjson.GetBytes(body, "model").String()
	if selectCodexRoute(parent, model, prior, true) != "siwc" {
		return false
	}
	return parent.SIWCExecutionCapacityFull(responseCacheOwnerForRequest(c, requestAPIKeyID(c)), session,
		gjson.GetBytes(body, "previous_response_id").String(), model, related)
}

// Recheck after root/window resolution: capacity may have filled since ingress.
// Detach only this child, using the existing replay/authorization machinery.
func (h *Handler) fallbackBackgroundSIWCCapacity(c *gin.Context, identity *requestSessionIdentity, body []byte) *api.APIError {
	if !CurrentRuntimeSettings().CodexForkAccountFallbackEnabled || !identity.requiresRootAccount ||
		c.Request.Context().Err() != nil || relaxedAccountFallbackFromContext(c.Request.Context()) != nil {
		return nil
	}
	match := backgroundAccountMatchFromContext(c.Request.Context())
	if match == nil || !relaxedSIWCParentAtCapacity(c, h.store.FindByID(match.accountID), identity.affinityID, identity.relatedToRoot, body, codexRouteFloor(c.Request.Context())) {
		return nil
	}
	changed, failure := h.detachBackgroundRequest(c, identity, body, relaxedSIWCCapacityReason)
	if changed {
		c.Set(sessionContinuityContextKey, nil)
		selectionTraceForRequest(c).DetachSessionBinding()
	}
	return failure
}
