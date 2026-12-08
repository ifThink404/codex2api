package admin

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func (h *Handler) BatchDeleteSIWCAgents(c *gin.Context) {
	accountID, err := strconv.ParseInt(c.Param("account_id"), 10, 64)
	var req struct {
		IDs []string `json:"ids"`
	}
	if err != nil || accountID <= 0 || c.ShouldBindJSON(&req) != nil || len(req.IDs) == 0 || len(req.IDs) > 128 {
		writeError(c, 400, "请选择 1～128 个智能体")
		return
	}
	ids, seen := make([]string, 0, len(req.IDs)), make(map[string]bool)
	for _, id := range req.IDs {
		if id == "" || strings.TrimSpace(id) != id || len(id) > 256 {
			writeError(c, 400, "智能体标识无效")
			return
		}
		if !seen[id] {
			ids, seen[id] = append(ids, id), true
		}
	}
	type result struct {
		ID      string `json:"id"`
		Success bool   `json:"success"`
		Error   string `json:"error,omitempty"`
		Warning string `json:"warning,omitempty"`
	}
	results := make([]result, 0, len(ids))
	deletedCount := 0
	for _, id := range ids {
		deleted := false
		if c.Request.Context().Err() != nil {
			err = c.Request.Context().Err()
		} else if h.store != nil {
			deleted, err = h.store.DeleteSIWCAgent(c.Request.Context(), accountID, id)
		} else {
			err = h.db.DeleteSIWCAgent(c.Request.Context(), accountID, id)
			deleted = err == nil
		}
		item := result{ID: id, Success: deleted}
		if deleted {
			deletedCount++
			if err != nil {
				item.Warning = "授权已删除，账号运行状态同步失败，请刷新列表后检查"
			}
		} else {
			switch {
			case errors.Is(err, auth.ErrSIWCAgentInUse):
				item.Error = "仍有请求占用，请等待请求完成后重试"
			case errors.Is(err, database.ErrSIWCBusy):
				item.Error = "授权正在刷新或更新，请稍后重试"
			case errors.Is(err, sql.ErrNoRows):
				item.Error = "智能体不存在或不属于当前账号，请刷新列表"
			case c.Request.Context().Err() != nil:
				item.Error = "操作已取消或超时，请刷新列表确认结果"
			default:
				item.Error = "删除失败，请刷新列表后重试"
			}
		}
		results = append(results, item)
	}
	if deletedCount > 0 {
		h.invalidateAccountSnapshotCaches()
	}
	c.JSON(200, gin.H{"results": results, "deleted": deletedCount, "failed": len(results) - deletedCount})
}
