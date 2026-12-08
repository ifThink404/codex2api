package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
)

func (h *Handler) siwcAgentProxyRoutes(ctx context.Context, parent int64, registration string) (auth.SIWCAgentProxyRoutes, error) {
	if h.store == nil {
		proxy, err := h.resolveOpenAIAuthorizationProxy(ctx, parent, nil)
		return auth.SIWCAgentProxyRoutes{Normal: auth.LocalProxyRoute{URL: proxy, Usable: err == nil}, Local: auth.LocalProxyRoute{Usable: true}, ModelUsesNormal: true}, err
	}
	a := h.store.FindByID(parent)
	if a == nil {
		if err := h.store.LoadAccountByID(ctx, parent); err != nil {
			return auth.SIWCAgentProxyRoutes{}, err
		}
		a = h.store.FindByID(parent)
	}
	if a == nil {
		return auth.SIWCAgentProxyRoutes{}, errors.New("账号未加载")
	}
	// Resolve the route for each purpose before constructing its client. A
	// separately bound child must not depend on the parent's proxy being valid.
	return h.store.ResolveSIWCAgentProxyRoutes(auth.WithSIWCRegistration(ctx, registration), a, ""), nil
}

func (h *Handler) validateSIWCAgentProxy(ctx context.Context, id int64, pool string) error {
	if id == 0 {
		return nil
	}
	if id < 0 {
		return errors.New("代理编号无效")
	}
	p, err := h.db.GetProxy(ctx, id)
	if err != nil || p.PoolType != pool {
		return errors.New("请选择对应代理池中的代理")
	}
	if !p.Enabled || p.TestStatus == "error" {
		return errors.New("请选择启用且测试未失败的代理")
	}
	return nil
}

func (h *Handler) UpdateSIWCProxyPoolSettings(c *gin.Context) {
	var req struct {
		Pool    string `json:"pool_type"`
		Enabled *bool  `json:"enabled"`
		Count   *int   `json:"exits_per_agent"`
	}
	if c.ShouldBindJSON(&req) != nil || (req.Pool != database.ProxyPoolNormal && req.Pool != database.ProxyPoolLocal) || (req.Enabled == nil && req.Count == nil) || req.Count != nil && (*req.Count < 1 || *req.Count > database.MaxSIWCProxyExits) {
		writeError(c, 400, "请选择代理池并提供开关或出口数量（1–64）")
		return
	}
	ctx := c.Request.Context()
	saved, err := h.db.UpdateSIWCProxyPoolSettings(ctx, req.Pool, req.Enabled, req.Count)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	if err := h.store.ReloadSIWCProxyPoolSettings(ctx, req.Pool); err != nil {
		writeError(c, 500, "子代理池配置已保存，运行状态加载失败，请刷新重试")
		return
	}
	h.invalidateAccountSnapshotCaches()
	c.JSON(200, saved)
}

func (h *Handler) balanceSIWCAgentProxies(c *gin.Context, ctx context.Context, req autoBalanceProxiesReq, pool, mode string, proxies []*database.ProxyRow) {
	bindings, err := h.db.ListSIWCAgentProxyBindings(ctx)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	candidates := make([]string, 0, len(proxies))
	ids := make(map[string]int64)
	for _, p := range proxies {
		key := strconv.FormatInt(p.ID, 10)
		candidates = append(candidates, key)
		ids[key] = p.ID
	}
	baseline := make(map[string]int64)
	var targets []balanceAccount
	// Temporary deterministic ordinals adapt the existing stable allocator to
	// registration identifiers; only real registration IDs are persisted.
	byOrdinal := make(map[int64]database.SIWCAgentProxyBinding)
	for i, b := range bindings {
		currentID := b.ForPool(pool)
		current := ""
		if currentID > 0 {
			current = strconv.FormatInt(currentID, 10)
		}
		if mode == "unbound" && len(b.IDsForPool(pool)) > 0 {
			for _, id := range b.IDsForPool(pool) {
				baseline[strconv.FormatInt(id, 10)]++
			}
			continue
		}
		id := int64(i + 1)
		byOrdinal[id] = b
		targets = append(targets, balanceAccount{id: id, current: current})
	}
	var result balanceResult
	if mode == "all" {
		result = computeLocalProxyBalance(targets, candidates, baseline, int64(req.MaxPerProxy))
	} else {
		result = computeProxyAssignments(targets, candidates, baseline, int64(req.MaxPerProxy))
	}
	changes := make([]database.SIWCAgentProxyChange, 0, len(result.assignments))
	for ordinal, key := range result.assignments {
		b := byOrdinal[ordinal]
		changes = append(changes, database.SIWCAgentProxyChange{RegistrationID: b.RegistrationID, ExpectedProxyID: b.ForPool(pool), ProxyID: ids[key]})
	}
	parents, changed, err := h.db.SetSIWCAgentProxyBindings(ctx, pool, changes)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	for _, parent := range parents {
		if err := h.reloadSIWCAccount(ctx, parent); err != nil {
			writeError(c, http.StatusInternalServerError, "绑定已保存，子授权运行状态加载失败，请刷新重试")
			return
		}
	}
	h.invalidateAccountSnapshotCaches()
	actual, err := h.db.ListSIWCAgentProxyBindings(ctx)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	counts := make(map[int64]int64)
	for _, b := range actual {
		for _, id := range b.IDsForPool(pool) {
			counts[id]++
		}
	}
	distribution := make([]autoBalanceDistribution, 0, len(proxies))
	for _, p := range proxies {
		distribution = append(distribution, autoBalanceDistribution{ProxyID: p.ID, Label: p.Label, BoundCount: counts[p.ID]})
	}
	security.SecurityAuditLog("SIWC_AGENT_PROXY_BALANCE", fmt.Sprintf("pool=%s mode=%s assigned=%d cap=%d ip=%s", pool, mode, changed, req.MaxPerProxy, c.ClientIP()))
	c.JSON(200, gin.H{"message": "SW 子授权均衡绑定完成", "assigned": changed, "kept": result.kept, "skipped": result.skipped + len(changes) - changed, "proxies_used": len(proxies), "distribution": distribution})
}
