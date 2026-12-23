package admin

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func (h *Handler) ReassignSIWCAgentProxies(c *gin.Context) {
	var req struct {
		Pool     string          `json:"pool_type"`
		Expected json.RawMessage `json:"expected_proxy_ids"`
	}
	if c.ShouldBindJSON(&req) != nil || (req.Pool != database.ProxyPoolNormal && req.Pool != database.ProxyPoolLocal) {
		writeError(c, http.StatusBadRequest, "请选择普通或本机代理池")
		return
	}
	var expected []int64
	if req.Expected != nil && (json.Unmarshal(req.Expected, &expected) != nil || expected == nil) {
		writeError(c, http.StatusBadRequest, database.ErrSIWCExpectedProxyIDs.Error())
		return
	}
	if h.store == nil || h.db == nil {
		writeError(c, http.StatusServiceUnavailable, "账号管理尚未就绪")
		return
	}
	saved, err := h.store.ReassignSIWCAgentProxies(c.Request.Context(), c.Param("id"), req.Pool, expected)
	if err != nil {
		if errors.Is(err, database.ErrSIWCExpectedProxyIDs) {
			writeError(c, http.StatusBadRequest, err.Error())
		} else if errors.Is(err, database.ErrSIWCProxyPoolDisabled) || errors.Is(err, database.ErrSIWCProxyFixed) || errors.Is(err, database.ErrSIWCProxyUnavailable) {
			writeError(c, http.StatusConflict, err.Error())
		} else {
			writeSIWCError(c, err)
		}
		return
	}
	if saved.Changed {
		h.invalidateAccountSnapshotCaches()
	}
	c.JSON(http.StatusOK, saved)
}
