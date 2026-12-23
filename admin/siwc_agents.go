package admin

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func (h *Handler) ListSIWCAgents(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("account_id"), 10, 64)
	if err != nil || h.store == nil {
		writeError(c, 400, "账号无效")
		return
	}
	a := h.store.FindByID(id)
	if a == nil {
		writeError(c, 404, "账号未加载")
		return
	}
	agents, waiting := a.SIWCAgentSnapshots()
	for i := range agents {
		agents[i].ModelEgress = h.store.DescribeSIWCModelEgress(a, agents[i])
	}
	gatewayUnavailable := false
	if len(agents) != 0 && h.db != nil {
		gateways, err := h.siwcGatewayCache.read(c.Request.Context(), strconv.FormatInt(id, 10), true, false, func(ctx context.Context) (map[string]*database.SIWCGatewayInfo, bool, error) {
			result, err := h.db.SIWCGatewaysForAccount(ctx, id)
			return result, err == nil, err
		})
		gatewayUnavailable = err != nil
		for i := range agents {
			agents[i].LastGateway = gateways[agents[i].ID]
		}
	}
	a.Mu().RLock()
	creditEnabled, creditSkip := a.CreditEnabled, a.CreditSkipUsageWindow
	a.Mu().RUnlock()
	c.JSON(200, gin.H{"agents": agents, "waiting": waiting, "concurrency_limit": a.GetDynamicConcurrencyLimit(), "default_concurrency": a.GetSIWCDefaultConcurrencyLimit(), "connections": proxy.SIWCAgentConnections(id), "sampled_at": time.Now().UTC(), "single_instance": true, "credit_enabled": creditEnabled, "credit_skip_usage_window": creditSkip, "account_enabled": atomic.LoadInt32(&a.DispatchPaused) == 0, "account_available": a.IsAvailable(), "account_status": a.RuntimeStatus(), "siwc_enabled": a.UsesSIWCInference(),
		"gateway_observations_unavailable": gatewayUnavailable, "child_proxy_pools": gin.H{"normal": h.store.SIWCChildProxyPoolEnabled(database.ProxyPoolNormal), "local": h.store.SIWCChildProxyPoolEnabled(database.ProxyPoolLocal)}})
}

func (h *Handler) UpdateSIWCAgent(c *gin.Context) {
	var req struct {
		ProxyID      *int64    `json:"proxy_id"`
		LocalProxyID *int64    `json:"local_proxy_id"`
		Label        *string   `json:"label"`
		Enabled      *bool     `json:"enabled"`
		Models       *[]string `json:"allowed_models"`
	}
	if c.ShouldBindJSON(&req) != nil {
		writeError(c, 400, "请求格式错误")
		return
	}
	if req.Label != nil && len([]rune(*req.Label)) > 80 {
		writeError(c, 400, "名称最多 80 字")
		return
	}
	if req.Models != nil {
		if err := auth.ValidateCodexRouteModels(*req.Models); err != nil {
			writeError(c, 400, err.Error())
			return
		}
	}
	ctx := c.Request.Context()
	for _, binding := range []struct {
		id   *int64
		pool string
	}{{req.ProxyID, database.ProxyPoolNormal}, {req.LocalProxyID, database.ProxyPoolLocal}} {
		if binding.id != nil {
			if err := h.validateSIWCAgentProxy(ctx, *binding.id, binding.pool); err != nil {
				writeError(c, 400, err.Error())
				return
			}
		}
	}
	id, err := h.db.SIWCAccountID(ctx, c.Param("id"))
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	patch := make(map[string]interface{})
	if req.ProxyID != nil {
		patch["proxy_id"] = *req.ProxyID
	}
	if req.LocalProxyID != nil {
		patch["local_proxy_id"] = *req.LocalProxyID
	}
	if req.Label != nil {
		patch["label"] = strings.TrimSpace(*req.Label)
	}
	if req.Enabled != nil {
		patch["enabled"] = *req.Enabled
	}
	if req.Models != nil {
		patch["allowed_models"] = *req.Models
	}
	if err := h.db.PatchSIWCAgent(ctx, id, c.Param("id"), patch); err != nil {
		writeSIWCError(c, err)
		return
	}
	if err := h.reloadSIWCAccount(ctx, id); err != nil {
		writeSIWCError(c, err)
		return
	}
	h.invalidateAccountSnapshotCaches()
	c.JSON(200, gin.H{"message": "已保存"})
}

// Explicit administrator action only; polling this panel never starts inference.
func (h *Handler) TestSIWCAgent(c *gin.Context) {
	var req struct {
		Model string `json:"model"`
	}
	if c.ShouldBindJSON(&req) != nil || strings.TrimSpace(req.Model) == "" || len(req.Model) > 200 {
		writeError(c, 400, "请选择模型")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 90*time.Second)
	defer cancel()
	id, err := h.db.SIWCAccountID(ctx, c.Param("id"))
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	if h.store == nil || h.store.FindByID(id) == nil {
		writeError(c, 404, "账号未加载")
		return
	}
	a := h.store.FindByID(id)
	currentProxy, err := h.resolveOpenAIAuthorizationProxy(ctx, id, nil)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	ctx = auth.WithSIWCRegistration(ctx, c.Param("id"))
	body := []byte(`{"model":` + strconv.Quote(req.Model) + `,"input":[{"role":"user","content":"Reply OK."}],"stream":true}`)
	start := time.Now()
	before := a.CaptureSIWCUsageReset()
	resp, err := h.executeSIWCConnectionTest(ctx, a, body, currentProxy)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if proxy.IsSIWCUsageLimit429(resp, data) {
			proxy.Apply429Cooldown(h.store, a, data, resp, req.Model)
			c.JSON(http.StatusOK, gin.H{"status": "rate_limited", "http_status": resp.StatusCode, "error_code": proxy.SIWCUsageLimitErrorCode, "duration_ms": time.Since(start).Milliseconds()})
			return
		}
		c.JSON(200, gin.H{"status": "error", "http_status": resp.StatusCode, "error_code": gjson.GetBytes(data, "error.code").String(), "duration_ms": time.Since(start).Milliseconds()})
		return
	}
	output, code, completed, limited := "", "", false, false
	err = proxy.ReadSSEStreamWithEvent(resp.Body, func(_ string, event []byte) bool {
		kind := gjson.GetBytes(event, "type").String()
		if kind == "response.output_text.delta" && len(output) < 8192 {
			delta := gjson.GetBytes(event, "delta").String()
			if len(delta) > 8192-len(output) {
				delta = delta[:8192-len(output)]
			}
			output += delta
		}
		if (kind == "error" || kind == "response.failed" || kind == "response.error" || kind == "response.incomplete" || kind == "response.completed") && proxy.IsSIWCUsageLimitError(event) {
			limited = proxy.IsSIWCUsageLimit429(resp, event)
			if limited {
				proxy.Apply429Cooldown(h.store, a, event, resp, req.Model)
			}
			code = proxy.SIWCUsageLimitErrorCode
			return false
		}
		if kind == "response.completed" {
			status := gjson.GetBytes(event, "response.status").String()
			completed = (status == "" || status == "completed") && !gjson.GetBytes(event, "response.error.code").Exists()
			if completed && output == "" {
				output = extractCompletedOutputText(event)
				if len(output) > 8192 {
					output = output[:8192]
				}
			}
			return false
		}
		if kind == "error" || kind == "response.failed" {
			code = gjson.GetBytes(event, "error.code").String()
			if code == "" {
				code = gjson.GetBytes(event, "response.error.code").String()
			}
			return false
		}
		return true
	})
	status := "success"
	if limited {
		status = "rate_limited"
	} else if err != nil || !completed {
		status = "error"
		if code == "" {
			code = "stream_incomplete"
		}
	}
	if status == "success" && strings.TrimSpace(output) != "" && (resp.Request == nil || !auth.SIWCAgentCredentialRejected(resp.Request.Context())) {
		h.store.RecordSIWCManualTestSuccess(a, before, true)
		h.invalidateAccountSnapshotCaches()
	}
	c.JSON(200, gin.H{"status": status, "output": output, "error_code": code, "duration_ms": time.Since(start).Milliseconds(), "registration_id": c.Param("id")})
}
