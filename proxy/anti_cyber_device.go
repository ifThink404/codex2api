package proxy

import (
	"context"
	"log"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

const contextDeviceTriggerHandled = "anti_cyber_device_trigger_handled"

// Match the audit grouping predicate. Never substitute a connection, account,
// IP address or shared API key when the per-request identity is ambiguous.
func antiCyberDeviceKey(d database.PromptIncidentDevice) string {
	if d.DeviceStatus == "original" || d.DeviceStatus == "observed" {
		return d.DeviceKey
	}
	return ""
}

func (h *Handler) antiCyberDeviceLocked(c *gin.Context, apiKeyID int64) bool {
	now := time.Now()
	if h == nil || c == nil || !h.db.HasAntiCyberDeviceLocks(now) || !antiCyberEngine().Config().DeviceLockEnabled {
		return false
	}
	return h.db.AntiCyberDeviceLocked(antiCyberDeviceKey(promptIncidentDevice(c, apiKeyID)), now)
}

// Called only on a confirmed upstream cyber_policy, independently of whether
// any text was suitable for learning or the asynchronous audit queue is full.
func (h *Handler) recordAntiCyberDeviceTrigger(c *gin.Context, d database.PromptIncidentDevice, apiKeyID int64, requestID string) {
	key := antiCyberDeviceKey(d)
	if h == nil || h.db == nil || c == nil || c.Request == nil || key == "" || requestID == "" || c.GetString(contextDeviceTriggerHandled) == requestID {
		return
	}
	if passiveInternalRequestAuthorized(c) || c.GetBool("prompt_intelligence_internal") {
		return
	}
	threshold, hours, enabled := antiCyberEngine().DeviceTriggerPolicy(apiKeyID, trustedGatewayUserID(c))
	if !enabled {
		return
	}
	// A client disconnect must not cancel a confirmed strike. A retry uses the
	// same server-issued token so an ambiguous commit can never double count.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 2*time.Second)
	defer cancel()
	now := time.Now()
	for attempt := 0; attempt < 2; attempt++ {
		_, _, err := h.db.RecordAntiCyberDeviceTrigger(ctx, key, requestID, threshold, hours, now)
		if err == nil {
			c.Set(contextDeviceTriggerHandled, requestID)
			return
		}
		if ctx.Err() != nil || attempt == 1 {
			log.Printf("[AntiCyber] failed to persist confirmed device strike: %v", err)
			return
		}
	}
}
