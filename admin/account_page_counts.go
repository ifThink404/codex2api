package admin

import (
	"context"
	"net/http"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

type accountPageCounts struct {
	SuccessRequests    int64            `json:"success_requests"`
	ErrorRequests      int64            `json:"error_requests"`
	RetryErrorRequests int64            `json:"retry_error_requests"`
	RateLimitAttempts  int64            `json:"rate_limit_attempts"`
	ErrorStatusCounts  map[int]int64    `json:"error_status_counts,omitempty"`
	SuccessModelCounts map[string]int64 `json:"success_model_counts,omitempty"`
}

// The caller has already checked the page size and deduplicated IDs. Use
// the same read path as the legacy inline response. A zero-valued item is
// emitted only for an account with no rows after a successful read.
func (h *Handler) getAccountPageCounts(c *gin.Context, ctx context.Context, ids []int64) {
	counts, err := h.pageRequestCounts(ctx, ids, c.Query("fresh") == "1")
	if err != nil {
		writeInternalError(c, err)
		return
	}
	result := make(map[int64]accountPageCounts, len(ids))
	for _, id := range ids {
		result[id] = displayAccountCounts(counts[id])
	}
	c.JSON(http.StatusOK, gin.H{"stats": result})
}

func displayAccountCounts(count *database.AccountRequestCount) accountPageCounts {
	var item accountPageCounts
	if count != nil {
		item.SuccessRequests = count.SuccessCount
		item.ErrorRequests = count.ErrorCount
		item.RetryErrorRequests = count.RetryErrorCount
		item.RateLimitAttempts = count.RateLimitAttemptCount
		item.ErrorStatusCounts = count.ErrorStatusCounts
		item.SuccessModelCounts = count.SuccessModelCounts
	}

	return item
}
