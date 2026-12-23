package admin

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

func (h *Handler) GetBillingHistoryRepairReport(c *gin.Context) {
	accountID, errAccount := strconv.ParseInt(c.DefaultQuery("account_id", "0"), 10, 64)
	limit, errLimit := strconv.Atoi(c.DefaultQuery("limit", "100"))
	offset, errOffset := strconv.Atoi(c.DefaultQuery("offset", "0"))
	status := c.Query("status")
	if errAccount != nil || errLimit != nil || errOffset != nil || accountID < 0 || limit < 1 || limit > 500 || offset < 0 || offset > 100000 || (status != "" && status != "repaired" && status != "needs_review" && status != "unchanged") {
		writeError(c, http.StatusBadRequest, "历史修复查询参数无效")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	report, err := h.db.GetBillingHistoryRepairReport(ctx, accountID, status, limit, offset)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	c.JSON(http.StatusOK, report)
}
