package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
)

type subscriptionRenewalControl struct {
	Allowed  bool   `json:"allowed"`
	Reason   string `json:"reason,omitempty"`
	Revision string `json:"revision"`
}

func subscriptionRenewalControlFor(account *auth.Account, now time.Time) subscriptionRenewalControl {
	meta := account.SubscriptionMetaSnapshot()
	facts, _ := json.Marshal(meta)
	sum := sha256.Sum256(append([]byte(fmt.Sprintf("%d\x00%s\x00", account.ID(), account.EffectiveAccountID())), facts...))
	control := subscriptionRenewalControl{Revision: hex.EncodeToString(sum[:])}
	deny := func(reason string) subscriptionRenewalControl { control.Reason = reason; return control }
	if account.IsOpenAIResponsesAPI() || account.IsGrokAPI() || account.IsAntigravityAPI() || account.IsClaudeOAuth() || account.IsClaudeAPIKey() || account.GetAccessToken() == "" {
		return deny("此账号缺少可管理订阅的原生授权")
	}
	if op := meta.RenewalOperation; op != nil && (op.State == "pending" || op.State == "uncertain") {
		return deny("上次操作结果尚未确认，请先手动刷新订阅状态")
	}
	if meta.Record == nil || meta.SyncState != auth.SubscriptionSyncConfirmed || meta.Record.Current.InvalidFields {
		return deny("请先刷新订阅状态，确认账单及购买来源")
	}
	snapshot := meta.Record.Current
	if snapshot.Plan == "" || snapshot.Plan == "free" || snapshot.Plan == "api" {
		return deny("没有可切换的付费订阅，请在官方订阅页面处理")
	}
	if snapshot.Delinquent != nil && *snapshot.Delinquent || snapshot.EntitlementDelinquent != nil && *snapshot.EntitlementDelinquent {
		return deny("欠费账号关闭续费可能立即结束订阅且无法恢复，请在官方订阅页面处理")
	}
	if snapshot.Delinquent == nil || snapshot.EntitlementDelinquent != nil && *snapshot.EntitlementDelinquent != *snapshot.Delinquent {
		return deny("账单状态尚未确认，请先刷新订阅状态")
	}
	if snapshot.NoSubscription || snapshot.Active == nil || !*snapshot.Active || snapshot.EntitlementActive != nil && !*snapshot.EntitlementActive {
		return deny("没有可切换的活跃订阅，请在官方订阅页面处理")
	}
	if snapshot.Gratis == nil || *snapshot.Gratis || snapshot.Trial == nil || *snapshot.Trial {
		return deny("试用、赠送或付款类型未确认的订阅，请在官方订阅页面处理")
	}
	if snapshot.PurchaseOrigin != "chatgpt_web" && snapshot.PurchaseOrigin != "chatgpt_mobile_ios_web_view" {
		return deny("此订阅需在原购买平台管理自动续费")
	}
	if meta.WillRenew != auth.SubscriptionAutoRenewEnabled && meta.WillRenew != auth.SubscriptionAutoRenewDisabled {
		return deny("自动续费状态未知，请先刷新订阅状态")
	}
	until, err := time.Parse(time.RFC3339, snapshot.PeriodUntil)
	if err != nil || !until.After(now) {
		return deny("订阅周期已结束或日期未知，请在官方订阅页面处理")
	}
	control.Allowed = true
	return control
}

// SetAccountSubscriptionAutoRenew is an explicit admin-only billing action.
// All eligibility checks use the saved observation; there is no implicit GET,
// credential refresh, model probe or automatic mutation retry.
func (h *Handler) SetAccountSubscriptionAutoRenew(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(c, http.StatusBadRequest, "无效的账号 ID")
		return
	}
	var body struct {
		Enabled          *bool  `json:"enabled"`
		Confirmed        bool   `json:"confirmed"`
		ExpectedRevision string `json:"expected_revision"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	if c.ShouldBindJSON(&body) != nil || body.Enabled == nil || !body.Confirmed || body.ExpectedRevision == "" {
		writeError(c, http.StatusBadRequest, "请确认自动续费操作并提交最新订阅状态")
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
		writeError(c, http.StatusNotFound, "账号不存在")
		return
	}
	if !account.BeginSubscriptionSync() {
		c.Header("Retry-After", "5")
		writeError(c, http.StatusTooManyRequests, "订阅操作进行中，请等待完成")
		return
	}
	defer account.EndSubscriptionSync()
	reply := func(outcome, message string) {
		h.invalidateAccountSnapshotCaches()
		c.JSON(http.StatusOK, gin.H{"outcome": outcome, "error": message, "subscription": account.SubscriptionDetailsView(time.Now()), "renewal_control": subscriptionRenewalControlFor(account, time.Now())})
	}
	control := subscriptionRenewalControlFor(account, time.Now())
	if !control.Allowed {
		reply("blocked", control.Reason)
		return
	}
	meta := account.SubscriptionMetaSnapshot()
	if (meta.WillRenew == auth.SubscriptionAutoRenewEnabled) == *body.Enabled {
		reply("unchanged", "")
		return
	}
	if control.Revision != body.ExpectedRevision {
		reply("blocked", "账号或订阅状态已变化，请重新打开详情后确认")
		return
	}
	if op := meta.RenewalOperation; op != nil {
		at, _ := time.Parse(time.RFC3339, op.At)
		if time.Since(at) < 5*time.Second {
			c.Header("Retry-After", "5")
			writeError(c, http.StatusTooManyRequests, "刚刚已操作过，请等待 5 秒后再试")
			return
		}
	}
	proxyURL, usable := h.store.ResolveUsablePurposeProxyForAccount(account, auth.ProxySubscription)
	if !usable || proxyURL == "" && !(auth.PurposeProxyEnabled(auth.ProxySubscription) && proxy.IsResinEnabled()) {
		reply("blocked", "自动续费操作需要可用的订阅代理，请检查代理配置")
		return
	}
	if err := h.store.SaveSubscriptionRenewalOperation(account, auth.NewSubscriptionRenewalOperation(*body.Enabled, "pending", "")); err != nil {
		reply("blocked", "无法保存操作记录，本次未向上游提交")
		return
	}
	// Finish storing the result even if the browser closes while the POST is in flight.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 20*time.Second)
	defer cancel()
	err = proxy.SetChatGPTSubscriptionAutoRenew(ctx, account, proxyURL, *body.Enabled)
	state, message := "confirmed", ""
	if err != nil {
		state, message = "failed", err.Error()
		if proxy.SubscriptionRenewalOutcomeUncertain(err) {
			state = "uncertain"
		}
	}
	if saveErr := h.store.SaveSubscriptionRenewalOperation(account, auth.NewSubscriptionRenewalOperation(*body.Enabled, state, message)); saveErr != nil {
		reply("uncertain", "上游操作已结束，但本地记录保存失败；请先刷新订阅状态，不要重复提交")
		return
	}
	reply(state, message)
}
