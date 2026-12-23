package admin

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

// Only a masked label is needed in log filters. MaskedAPIKeyRow also
// contains the raw key for the key management page and must not be used here.
type apiKeyOption struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Key  string `json:"key"`
}

// APIKeyStatus is the authenticated banner's existence check. Keep the same
// definition of a configured key as ListAPIKeys, including disabled keys.
func (h *Handler) APIKeyStatus(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	count, err := h.db.CountAPIKeys(ctx)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"configured": count > 0})
}
