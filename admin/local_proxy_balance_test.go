package admin

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestLocalProxyBalanceRedistributesWithMinimalChanges(t *testing.T) {
	candidates := make([]string, 30)
	for i := range candidates {
		candidates[i] = fmt.Sprintf("%02d", i+1)
	}
	targets := make([]balanceAccount, 85)
	for i := range targets {
		targets[i] = balanceAccount{id: int64(i + 1), current: candidates[0]}
	}
	result := computeLocalProxyBalance(targets, candidates, nil, 0)
	require.Len(t, result.assignments, 82)
	require.Equal(t, 3, result.kept)
	require.Zero(t, result.skipped)
	for _, load := range result.load {
		require.Contains(t, []int64{2, 3}, load)
	}
	for i := range targets {
		if next, ok := result.assignments[targets[i].id]; ok {
			targets[i].current = next
		}
	}
	stable := computeLocalProxyBalance(targets, candidates, nil, 0)
	require.Empty(t, stable.assignments, "balanced bindings must not churn IPs")
	require.Equal(t, 85, stable.kept)
	require.Equal(t, result.load, stable.load)
}

func TestLocalProxyBalanceHonorsBaselineAndInsufficientCapacity(t *testing.T) {
	targets := []balanceAccount{{id: 1, current: "busy"}, {id: 2, current: "busy"}, {id: 3, current: "busy"}, {id: 4, current: "busy"}, {id: 5, current: "busy"}}
	result := computeLocalProxyBalance(targets, []string{"busy", "a", "b"}, map[string]int64{"busy": 10}, 0)
	require.Equal(t, map[string]int64{"busy": 10, "a": 3, "b": 2}, result.load)
	require.Len(t, result.assignments, 5)

	result = computeLocalProxyBalance(targets[:3], []string{"busy", "other"}, nil, 1)
	require.Equal(t, 1, result.kept)
	require.Len(t, result.assignments, 1)
	require.Equal(t, 1, result.skipped)
	require.Equal(t, map[string]int64{"busy": 2, "other": 1}, result.load, "skipped existing bindings remain in the actual counts")
	result = computeLocalProxyBalance(targets, nil, nil, 0)
	require.Empty(t, result.assignments)
	require.Equal(t, 5, result.skipped)
}

func TestLocalProxyBalanceAPIIsolationPersistenceAndEligibility(t *testing.T) {
	h := newSIWCImportHandler(t)
	ctx := t.Context()
	normal, err := h.db.InsertProxy(ctx, "http://normal-balance.test:80", "normal")
	require.NoError(t, err)
	first, err := h.db.InsertProxy(ctx, "http://local-a.test:80", "a", database.ProxyPoolLocal)
	require.NoError(t, err)
	second, err := h.db.InsertProxy(ctx, "http://local-b.test:80", "b", database.ProxyPoolLocal)
	require.NoError(t, err)
	bad, err := h.db.InsertProxy(ctx, "http://local-bad.test:80", "bad", database.ProxyPoolLocal)
	require.NoError(t, err)
	require.NoError(t, h.db.UpdateProxyTestResult(ctx, bad, "http://local-bad.test:80", database.ProxyTestStatusError, "", "", 0))
	disabled, err := h.db.InsertProxy(ctx, "http://local-off.test:80", "off", database.ProxyPoolLocal)
	require.NoError(t, err)
	off := false
	require.NoError(t, h.db.UpdateProxy(ctx, disabled, nil, nil, &off))
	var ids []int64
	for i := 0; i < 4; i++ {
		var id int64
		if i == 3 {
			id, err = h.db.InsertATAccount(ctx, "at-only", "synthetic-at", "http://normal-balance.test:80")
		} else {
			id, err = h.db.InsertAccount(ctx, fmt.Sprintf("parent-%d", i), "synthetic-rt", "http://normal-balance.test:80")
		}
		require.NoError(t, err)
		ids = append(ids, id)
		require.NoError(t, h.db.SetAccountLocalProxy(ctx, id, first))
		require.NoError(t, h.store.LoadAccountByID(ctx, id))
	}
	require.NoError(t, h.db.SetLocalProxyPoolEnabled(ctx, true))
	require.NoError(t, h.store.ReloadLocalProxyPool())
	request := fmt.Sprintf(`{"pool_type":"local","mode":"all","proxy_ids":[%d,%d,%d,%d,%d]}`, normal, first, second, bad, disabled)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("POST", "/api/admin/proxies/auto-balance", strings.NewReader(request))
	h.AutoBalanceProxies(c)
	require.Equal(t, 200, w.Code, w.Body.String())
	var result struct {
		Assigned     int                       `json:"assigned"`
		Kept         int                       `json:"kept"`
		Distribution []autoBalanceDistribution `json:"distribution"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	require.Equal(t, 2, result.Assigned)
	require.Equal(t, 2, result.Kept)
	require.Len(t, result.Distribution, 2)
	for _, item := range result.Distribution {
		require.EqualValues(t, 2, item.BoundCount)
	}
	bindings, err := h.db.LocalProxyBindings(ctx)
	require.NoError(t, err)
	for _, id := range ids {
		row, err := h.db.GetAccountByID(ctx, id)
		require.NoError(t, err)
		require.Equal(t, "http://normal-balance.test:80", row.ProxyURL)
		require.Contains(t, []int64{first, second}, bindings[id].ProxyID)
		require.Equal(t, bindings[id].ProxyID, h.store.LocalProxyRoute(id).ProxyID)
		require.Equal(t, h.store.LocalProxyRoute(id), h.store.FindByID(id).LocalProxyRoute())
	}
	require.NoError(t, h.store.ReloadLocalProxyPool())
	afterReload, err := h.db.LocalProxyBindings(ctx)
	require.NoError(t, err)
	require.Equal(t, bindings, afterReload, "ordinary reload must retain the balanced pins")
	require.NoError(t, h.db.SetLocalProxyPoolEnabled(ctx, false))
	require.NoError(t, h.store.RefreshLocalProxyBindings())
	for _, id := range ids {
		require.Empty(t, h.store.LocalProxyRoute(id).URL, "balancing must not bypass the pool's off switch")
		require.Equal(t, bindings[id].ProxyID, h.store.LocalProxyRoute(id).ProxyID)
	}
}

func TestLocalProxyBalanceUnboundCapDoesNotAutoAssignSkippedAccounts(t *testing.T) {
	h := newSIWCImportHandler(t)
	ctx := t.Context()
	proxyID, err := h.db.InsertProxy(ctx, "http://local-cap.test:80", "cap", database.ProxyPoolLocal)
	require.NoError(t, err)
	var ids []int64
	for i := 0; i < 3; i++ {
		id, err := h.db.InsertAccount(ctx, fmt.Sprintf("unbound-%d", i), "synthetic", "http://normal.test:80")
		require.NoError(t, err)
		require.NoError(t, h.store.LoadAccountByID(ctx, id))
		ids = append(ids, id)
	}
	require.NoError(t, h.db.SetLocalProxyPoolEnabled(ctx, true))
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("POST", "/api/admin/proxies/auto-balance", strings.NewReader(`{"pool_type":"local","mode":"unbound","max_per_proxy":1}`))
	h.AutoBalanceProxies(c)
	require.Equal(t, 200, w.Code, w.Body.String())
	var result struct{ Assigned, Skipped int }
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	require.Equal(t, 1, result.Assigned)
	require.Equal(t, 2, result.Skipped)
	bindings, err := h.db.LocalProxyBindings(ctx)
	require.NoError(t, err)
	require.Len(t, bindings, 1)
	require.Equal(t, proxyID, bindings[ids[0]].ProxyID)
	for _, id := range ids[1:] {
		require.Empty(t, h.store.LocalProxyRoute(id).URL)
	}
	for _, body := range []string{`{"pool_type":"wrong"}`, `{"pool_type":"local","mode":"invalid"}`, `{"pool_type":"local","max_per_proxy":-1}`, `{"pool_type":"local","proxy_ids":[99999]}`} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("POST", "/api/admin/proxies/auto-balance", strings.NewReader(body))
		h.AutoBalanceProxies(c)
		require.Equal(t, 400, w.Code, w.Body.String())
	}
}

func TestLocalProxyBalanceChannelScopeAndUnboundMode(t *testing.T) {
	h := newSIWCImportHandler(t)
	ctx := t.Context()
	first, err := h.db.InsertProxy(ctx, "http://scoped-a.test:80", "a", database.ProxyPoolLocal)
	require.NoError(t, err)
	second, err := h.db.InsertProxy(ctx, "http://scoped-b.test:80", "b", database.ProxyPoolLocal)
	require.NoError(t, err)
	var codexIDs, grokIDs []int64
	for i := 0; i < 3; i++ {
		codexID, err := h.db.InsertAccount(ctx, fmt.Sprintf("codex-%d", i), "synthetic", "")
		require.NoError(t, err)
		grokID, err := h.db.InsertAccountWithUpstream(ctx, fmt.Sprintf("grok-%d", i), "xai", database.UpstreamChannelGrok, map[string]interface{}{"upstream_type": database.UpstreamChannelGrok}, "")
		require.NoError(t, err)
		codexIDs, grokIDs = append(codexIDs, codexID), append(grokIDs, grokID)
		require.NoError(t, h.db.SetAccountLocalProxy(ctx, codexID, first))
		require.NoError(t, h.db.SetAccountLocalProxy(ctx, grokID, first))
	}
	run := func(mode string) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("POST", "/api/admin/proxies/auto-balance", strings.NewReader(fmt.Sprintf(`{"pool_type":"local","channel":"codex","mode":%q}`, mode)))
		h.AutoBalanceProxies(c)
		require.Equal(t, 200, w.Code, w.Body.String())
	}
	run("all")
	bindings, err := h.db.LocalProxyBindings(ctx)
	require.NoError(t, err)
	for _, id := range grokIDs {
		require.Equal(t, first, bindings[id].ProxyID, "out-of-scope bindings must remain fixed baseline load")
		require.True(t, bindings[id].Manual)
	}
	for _, id := range codexIDs {
		require.Equal(t, second, bindings[id].ProxyID)
	}
	unboundID, err := h.db.InsertAccount(ctx, "codex-unbound", "synthetic", "")
	require.NoError(t, err)
	run("unbound")
	after, err := h.db.LocalProxyBindings(ctx)
	require.NoError(t, err)
	require.Equal(t, first, after[unboundID].ProxyID)
	for id, binding := range bindings {
		require.Equal(t, binding, after[id], "unbound mode must preserve every existing binding")
	}
	require.Empty(t, h.store.LocalProxyRoute(unboundID).URL, "saving bindings while the pool is off must remain direct")
}
