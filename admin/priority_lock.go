package admin

import (
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

// adminUIClientHeader marks requests sent by the admin web UI.
const (
	adminUIClientHeader = "X-Codex2API-Client"
	adminUIClientValue  = "admin-ui"
)

// dropExternalPriorityUpdate removes a scheduler priority change from u when
// only the admin web UI may change priorities and the request came from
// elsewhere. The rest of the update still applies. It reports whether a
// priority change was dropped.
func (h *Handler) dropExternalPriorityUpdate(c *gin.Context, u *accountSchedulerUpdate) bool {
	if !u.SchedulerPriority.Set || !h.store.AccountPriorityUIOnly() || c.GetHeader(adminUIClientHeader) == adminUIClientValue {
		return false
	}
	u.SchedulerPriority = database.OptionalNullInt64{}
	delete(u.CredentialUpdates, "scheduler_priority")
	if len(u.CredentialUpdates) == 0 {
		u.CredentialUpdates = nil
	}
	return true
}
