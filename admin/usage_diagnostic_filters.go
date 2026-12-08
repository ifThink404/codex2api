package admin

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func parseUsageDiagnosticFilters(c *gin.Context, filter *database.UsageLogFilter) bool {
	filter.SafetyBuffering = strings.TrimSpace(c.Query("safety_buffering"))
	switch filter.SafetyBuffering {
	case "", "normal", "abnormal", "unknown":
	default:
		writeError(c, http.StatusBadRequest, "safety_buffering must be normal, abnormal, or unknown")
		return false
	}
	if raw := strings.TrimSpace(c.Query("first_token_gt_ms")); raw != "" {
		value, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || value < 0 {
			writeError(c, http.StatusBadRequest, "first_token_gt_ms must be an integer between 0 and 2147483647")
			return false
		}
		ms := int(value)
		filter.FirstTokenGT = &ms
	}
	return true
}
