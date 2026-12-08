package admin

import (
	"container/heap"
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"

	"github.com/codex2api/database"
	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
)

type localProxyQuota struct {
	key      string
	load     int64
	retained int64
}

type localProxyQuotaHeap []localProxyQuota

func (q localProxyQuotaHeap) Len() int { return len(q) }
func (q localProxyQuotaHeap) Less(i, j int) bool {
	if q[i].load != q[j].load {
		return q[i].load < q[j].load
	}
	if q[i].retained != q[j].retained {
		return q[i].retained > q[j].retained
	}
	return q[i].key < q[j].key
}
func (q localProxyQuotaHeap) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *localProxyQuotaHeap) Push(v any)   { *q = append(*q, v.(localProxyQuota)) }
func (q *localProxyQuotaHeap) Pop() any {
	last := (*q)[len(*q)-1]
	*q = (*q)[:len(*q)-1]
	return last
}

// Balance existing local pins as well as new accounts. Allocate quotas first,
// then retain as many existing pins as those quotas allow. Non-target accounts
// remain fixed baseline load. The heap keeps large pools O(accounts log proxies).
func computeLocalProxyBalance(targets []balanceAccount, candidates []string, baseline map[string]int64, cap int64) balanceResult {
	result := balanceResult{assignments: map[int64]string{}, load: map[string]int64{}}
	existing := map[string]int64{}
	for _, account := range targets {
		existing[account.current]++
	}
	quotas := map[string]int64{}
	queue := localProxyQuotaHeap{}
	for _, key := range candidates {
		if _, seen := quotas[key]; seen {
			continue
		}
		quotas[key] = 0
		result.load[key] = baseline[key]
		if cap == 0 || baseline[key] < cap {
			queue = append(queue, localProxyQuota{key: key, load: baseline[key], retained: existing[key]})
		}
	}
	heap.Init(&queue)
	for range targets {
		if len(queue) == 0 {
			break
		}
		q := heap.Pop(&queue).(localProxyQuota)
		q.load++
		q.retained = max(0, q.retained-1)
		quotas[q.key]++
		if cap == 0 || q.load < cap {
			heap.Push(&queue, q)
		}
	}
	ordered := append([]balanceAccount(nil), targets...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].id < ordered[j].id })
	pending := make([]balanceAccount, 0, len(targets))
	for _, account := range ordered {
		if quotas[account.current] > 0 {
			quotas[account.current]--
			result.load[account.current]++
			result.kept++
		} else {
			pending = append(pending, account)
		}
	}
	keys := append([]string(nil), candidates...)
	sort.Strings(keys)
	next := 0
	for _, account := range pending {
		for next < len(keys) && quotas[keys[next]] == 0 {
			next++
		}
		if next == len(keys) {
			result.skipped++
			// Insufficient capacity must not unbind existing accounts. Include
			// unchanged overflow bindings in the reported actual distribution.
			if _, ok := result.load[account.current]; ok {
				result.load[account.current]++
			}
			continue
		}
		key := keys[next]
		quotas[key]--
		result.assignments[account.id] = key
		result.load[key]++
	}
	return result
}

func (h *Handler) balanceLocalProxies(c *gin.Context, ctx context.Context, req autoBalanceProxiesReq, channel, mode string, proxies []*database.ProxyRow) {
	rows, err := h.db.ListActiveByChannel(ctx, channel)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	bindings, err := h.db.LocalProxyBindings(ctx)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	candidates := make([]string, 0, len(proxies))
	proxyIDs := make(map[string]int64, len(proxies))
	for _, proxy := range proxies {
		key := strconv.FormatInt(proxy.ID, 10)
		candidates = append(candidates, key)
		proxyIDs[key] = proxy.ID
	}
	baseline := map[string]int64{}
	for _, binding := range bindings {
		baseline[strconv.FormatInt(binding.ProxyID, 10)]++
	}
	targets := make([]balanceAccount, 0, len(rows))
	for _, row := range rows {
		binding := bindings[row.ID]
		if mode == "unbound" && binding.ProxyID != 0 {
			continue
		}
		current := ""
		if binding.ProxyID != 0 {
			current = strconv.FormatInt(binding.ProxyID, 10)
			baseline[current]--
		}
		targets = append(targets, balanceAccount{id: row.ID, current: current})
	}
	var result balanceResult
	if mode == "all" {
		result = computeLocalProxyBalance(targets, candidates, baseline, int64(req.MaxPerProxy))
	} else {
		result = computeProxyAssignments(targets, candidates, baseline, int64(req.MaxPerProxy))
	}
	assignments := make(map[int64]int64, len(result.assignments))
	for accountID, key := range result.assignments {
		assignments[accountID] = proxyIDs[key]
	}
	if err = h.db.SetAccountLocalProxies(ctx, assignments); err != nil {
		writeInternalError(c, err)
		return
	}
	// Publishing must not run automatic assignment again: that would refill
	// accounts deliberately skipped by the requested per-proxy cap.
	if err = h.store.RefreshLocalProxyBindings(); err != nil {
		writeError(c, http.StatusInternalServerError, "本机代理绑定已保存，运行时加载失败，请刷新重试")
		return
	}
	h.invalidateAccountSnapshotCaches()
	distribution := make([]autoBalanceDistribution, 0, len(proxies))
	for _, proxy := range proxies {
		distribution = append(distribution, autoBalanceDistribution{ProxyID: proxy.ID, Label: proxy.Label, BoundCount: result.load[strconv.FormatInt(proxy.ID, 10)]})
	}
	sort.Slice(distribution, func(i, j int) bool { return distribution[i].ProxyID < distribution[j].ProxyID })
	security.SecurityAuditLog("LOCAL_PROXY_AUTO_BALANCE", fmt.Sprintf("channel=%s mode=%s assigned=%d kept=%d skipped=%d proxies=%d cap=%d ip=%s", channel, mode, len(assignments), result.kept, result.skipped, len(proxies), req.MaxPerProxy, c.ClientIP()))
	c.JSON(http.StatusOK, gin.H{"message": "本机代理均衡绑定完成", "assigned": len(assignments), "kept": result.kept, "skipped": result.skipped, "proxies_used": len(proxies), "distribution": distribution})
}
