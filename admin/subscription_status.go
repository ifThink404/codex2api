package admin

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
)

// 订阅状态查询与手动刷新：状态对象由服务端按业务时区计算，前端不再自行按
// 本机时间判定"今日到期/已超时"。手动刷新绕过后台探针的 6 小时节流，但有独立
// 的短限流——订阅端点在 Cloudflare 后面靠指纹伪装通过，连点只会抬高被拦概率。

// subscriptionManualRefreshMinInterval 同一账号两次手动刷新的最小间隔。
const subscriptionManualRefreshMinInterval = 30 * time.Second

// subscriptionStatusViewForRow 从 DB 行组装订阅状态对象（列表/详情共用）。
func subscriptionStatusViewForRow(row *database.AccountRow, planType string) *auth.SubscriptionStatusView {
	return subscriptionStatusViewForRowAt(row, planType, time.Now())
}

func subscriptionStatusViewForRowAt(row *database.AccountRow, planType string, now time.Time) *auth.SubscriptionStatusView {
	if row == nil {
		return nil
	}
	expiresAt := subscriptionExpiresAtForRow(row)
	meta := auth.SubscriptionMetaFromCredentials(row.GetCredential)
	return auth.BuildSubscriptionStatusView(planType, expiresAt, meta, now, time.Local)
}

// Keep list sorting and the subscription badge on the same persisted expiry.
// Authorization/token expiry is deliberately not a fallback for an unknown plan expiry.
func subscriptionExpiresAtForRow(row *database.AccountRow) time.Time {
	if raw := strings.TrimSpace(row.GetCredential("subscription_expires_at")); raw != "" {
		if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
			return parsed
		}
	}
	return time.Time{}
}

// GetAccountSubscription 返回账号当前订阅状态对象（幂等，不打上游）。
// GET /api/accounts/:id/subscription
func (h *Handler) GetAccountSubscription(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(c, http.StatusBadRequest, "无效的账号 ID")
		return
	}
	if h.store == nil {
		writeError(c, http.StatusServiceUnavailable, "账号服务尚未就绪")
		return
	}
	account := h.store.FindByID(id)
	if account == nil && h.db != nil {
		_ = h.store.LoadAccountByID(c.Request.Context(), id)
		account = h.store.FindByID(id)
	}
	if account == nil {
		writeError(c, http.StatusNotFound, "账号不在运行时池中")
		return
	}
	view := account.SubscriptionDetailsView(time.Now())
	if view == nil {
		c.JSON(http.StatusOK, gin.H{"supported": false})
		return
	}
	c.JSON(http.StatusOK, gin.H{"supported": true, "subscription": view, "renewal_control": subscriptionRenewalControlFor(account, time.Now())})
}

// RefreshAccountSubscription 立即向订阅提供方查询一次并返回结果分类与最新状态。
// POST /api/accounts/:id/subscription/refresh
//
// 结果 outcome：updated / unchanged / no_subscription / unsupported / failed。
// 失败不改 HTTP 状态码（仍 200），由 outcome + error 表达；只有账号不存在、
// 参数非法与限流才走 4xx。
func (h *Handler) RefreshAccountSubscription(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(c, http.StatusBadRequest, "无效的账号 ID")
		return
	}
	if h.store == nil {
		writeError(c, http.StatusServiceUnavailable, "账号服务尚未就绪")
		return
	}
	account := h.store.FindByID(id)
	if account == nil && h.db != nil {
		_ = h.store.LoadAccountByID(c.Request.Context(), id)
		account = h.store.FindByID(id)
	}
	if account == nil {
		writeError(c, http.StatusNotFound, "账号不在运行时池中")
		return
	}
	// 只有 Codex/ChatGPT 账号有订阅提供方可查；其他渠道直接报不支持。
	if account.IsOpenAIResponsesAPI() || account.IsGrokAPI() || account.IsAntigravityAPI() || account.IsClaudeOAuth() || account.IsClaudeAPIKey() {
		c.JSON(http.StatusOK, gin.H{"outcome": string(proxy.SubscriptionSyncUnsupported)})
		return
	}

	if account.GetAccessToken() == "" {
		c.JSON(http.StatusOK, gin.H{"outcome": string(proxy.SubscriptionSyncUnsupported), "error": "缺少 Codex 授权，无法查询续费时间；SIWC 授权不用于此查询"})
		return
	}

	now := time.Now()

	if !account.BeginSubscriptionSync() {
		c.JSON(http.StatusTooManyRequests, gin.H{
			"error":        "订阅状态同步进行中",
			"retry_after":  5,
			"subscription": account.SubscriptionStatusView(now),
		})
		return
	}
	defer account.EndSubscriptionSync()

	if checkedAt := account.SubscriptionMetaSnapshot().CheckedAt; !checkedAt.IsZero() {
		if elapsed := now.Sub(checkedAt); elapsed >= 0 && elapsed < subscriptionManualRefreshMinInterval {
			retryAfter := int((subscriptionManualRefreshMinInterval - elapsed).Seconds()) + 1
			c.Header("Retry-After", strconv.Itoa(retryAfter))
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error":        "刚刚已查询过订阅状态，请稍后再试",
				"retry_after":  retryAfter,
				"subscription": account.SubscriptionStatusView(now),
			})
			return
		}
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	result := proxy.SyncSubscriptionExpiry(ctx, h.store, account, h.store.ResolveProxyForAccount(account))

	h.invalidateAccountSnapshotCaches()
	resp := gin.H{"outcome": string(result.Outcome)}
	resp["renewal_control"] = subscriptionRenewalControlFor(account, time.Now())
	if result.Err != nil {
		resp["error"] = proxy.SubscriptionErrorSummary(result.Err)
	}
	if view := account.SubscriptionDetailsView(time.Now()); view != nil {
		resp["subscription"] = view
	}
	if !result.ExpiresAt.IsZero() {
		resp["subscription_expires_at"] = result.ExpiresAt.UTC().Format(time.RFC3339)
	}
	c.JSON(http.StatusOK, resp)
}
