package admin

import (
	"context"
	"net/http"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

// The manager uses the same query as the accounts table's today column.
// This lightweight view excludes model breakdowns and official usage probes.
func (h *Handler) getAccountCalendarStats(c *gin.Context, ids []int64) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	now := time.Now()
	starts := accountCalendarStarts(now)
	stats := make(map[int64]map[string]accountUsageWindow, len(ids))
	for _, id := range ids {
		stats[id] = map[string]accountUsageWindow{}
	}
	for _, period := range []string{"today", "week", "month"} {
		values, err := h.db.GetAccountUsageSinceByIDs(ctx, ids, starts[period])
		if err != nil {
			writeInternalError(c, err)
			return
		}
		for _, id := range ids {
			v := accountUsageWindow{}
			if row := values[id]; row != nil {
				v.Requests = row.Requests
				v.Tokens = row.Tokens
				v.AccountBilled = row.AccountBilled
				v.UserBilled = row.UserBilled
			}
			stats[id]["usage_"+period+"_detail"] = v
		}
	}
	_, offset := now.Zone()
	c.JSON(http.StatusOK, gin.H{"stats": stats, "calendar": gin.H{"starts": starts, "timezone": now.Location().String(), "utc_offset_seconds": offset, "observed_at": now}, "billing_basis": "account_billed"})
}

func accountCalendarStarts(now time.Time) map[string]time.Time {
	day := database.StartOfDay(now)
	return map[string]time.Time{"today": day, "week": day.AddDate(0, 0, -(int(day.Weekday())+6)%7), "month": time.Date(day.Year(), day.Month(), 1, 0, 0, 0, 0, day.Location())}
}
