package admin

import (
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"net/http"
	"sync"
)

func (h *Handler) GetProxyPurposePolicy(c *gin.Context) {
	p, err := h.db.GetProxyPurposePolicy(c.Request.Context())
	if err != nil {
		writeError(c, 500, "读取代理用途设置失败")
		return
	}
	c.JSON(200, p)
}
func (h *Handler) UpdateProxyPurposePolicy(c *gin.Context) {
	var req struct {
		NativeRefresh   *bool `json:"native_refresh"`
		SIWCRefresh     *bool `json:"siwc_refresh"`
		Usage           *bool `json:"usage"`
		PersonalCredits *bool `json:"personal_credits"`
		Subscription    *bool `json:"subscription"`
		Models          *bool `json:"models"`
	}
	if c.ShouldBindJSON(&req) != nil {
		writeError(c, 400, "代理用途设置无效")
		return
	}
	// Serialize partial updates in this admin process.
	maintenancePolicyMu.Lock()
	defer maintenancePolicyMu.Unlock()
	p, err := h.db.GetProxyPurposePolicy(c.Request.Context())
	if err != nil {
		writeError(c, 500, "读取代理用途设置失败")
		return
	}
	if req.NativeRefresh != nil {
		p.NativeRefresh = *req.NativeRefresh
	}
	if req.SIWCRefresh != nil {
		p.SIWCRefresh = *req.SIWCRefresh
	}
	if req.Usage != nil {
		p.Usage = *req.Usage
	}
	if req.PersonalCredits != nil {
		p.PersonalCredits = *req.PersonalCredits
	}
	if req.Subscription != nil {
		p.Subscription = *req.Subscription
	}
	if req.Models != nil {
		p.Models = *req.Models
	}
	if err = h.db.SetProxyPurposePolicy(c.Request.Context(), p); err != nil {
		writeError(c, 500, "保存代理用途设置失败")
		return
	}
	auth.SetProxyPurposePolicy(p)
	c.JSON(http.StatusOK, p)
}

var maintenancePolicyMu sync.Mutex
