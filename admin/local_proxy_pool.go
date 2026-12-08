package admin

import (
	"database/sql"
	"errors"
	"strconv"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func (h *Handler) GetLocalProxyPool(c *gin.Context) {
	enabled, err := h.db.LocalProxyPoolEnabled(c.Request.Context())
	if err != nil {
		writeError(c, 500, "读取本机代理池失败")
		return
	}
	c.JSON(200, gin.H{"enabled": enabled})
}

func (h *Handler) UpdateLocalProxyPool(c *gin.Context) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if c.ShouldBindJSON(&req) != nil || req.Enabled == nil {
		writeError(c, 400, "请提供 enabled")
		return
	}
	if err := h.db.SetLocalProxyPoolEnabled(c.Request.Context(), *req.Enabled); err != nil {
		writeError(c, 500, "保存本机代理池失败")
		return
	}
	if err := h.store.ReloadLocalProxyPool(); err != nil {
		writeError(c, 500, "配置已保存，本机代理池加载失败")
		return
	}
	h.invalidateAccountSnapshotCaches()
	c.JSON(200, gin.H{"enabled": *req.Enabled})
}

func (h *Handler) SetAccountLocalProxy(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	var req struct {
		ProxyID *int64 `json:"proxy_id"`
	}
	if err != nil || id <= 0 || c.ShouldBindJSON(&req) != nil || req.ProxyID == nil || *req.ProxyID < 0 {
		writeError(c, 400, "账号或本机代理无效")
		return
	}
	if _, err = h.db.GetAccountByID(c.Request.Context(), id); err != nil {
		writeError(c, 404, "账号不存在")
		return
	}
	if err = h.db.SetAccountLocalProxy(c.Request.Context(), id, *req.ProxyID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(c, 400, "请选择本机代理池中的代理")
		} else {
			writeError(c, 500, "保存本机代理绑定失败")
		}
		return
	}
	if err = h.store.ReloadLocalProxyPool(); err != nil {
		writeError(c, 500, "绑定已保存，运行时加载失败")
		return
	}
	h.invalidateAccountSnapshotCaches()
	c.JSON(200, h.store.LocalProxyRoute(id))
}

func (h *Handler) BatchSetAccountLocalProxy(c *gin.Context) {
	var req struct {
		IDs     []int64 `json:"ids"`
		ProxyID *int64  `json:"proxy_id"`
	}
	if c.ShouldBindJSON(&req) != nil || req.ProxyID == nil || *req.ProxyID < 0 || len(req.IDs) == 0 || len(req.IDs) > 1000 {
		writeError(c, 400, "账号列表或本机代理无效")
		return
	}
	if *req.ProxyID > 0 {
		p, err := h.db.GetProxy(c.Request.Context(), *req.ProxyID)
		if err != nil || p.PoolType != database.ProxyPoolLocal {
			writeError(c, 400, "请选择本机代理池中的代理")
			return
		}
	}
	success, failed := 0, 0
	seen := map[int64]bool{}
	for _, id := range req.IDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		if id <= 0 {
			failed++
			continue
		}
		if _, err := h.db.GetAccountByID(c.Request.Context(), id); err != nil {
			failed++
			continue
		}
		if err := h.db.SetAccountLocalProxy(c.Request.Context(), id, *req.ProxyID); err != nil {
			failed++
		} else {
			success++
		}
	}
	if err := h.store.ReloadLocalProxyPool(); err != nil {
		writeError(c, 500, "绑定已保存，运行时加载失败")
		return
	}
	h.invalidateAccountSnapshotCaches()
	c.JSON(200, gin.H{"success": success, "failed": failed})
}

func normalizedProxyPool(pool string) string {
	if pool == "local" {
		return "local"
	}
	return "normal"
}
