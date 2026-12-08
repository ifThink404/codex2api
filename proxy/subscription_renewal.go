package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/security"
)

// SubscriptionRenewalError distinguishes a rejected request from a write whose
// result could not be established. Never automatically replay a billing POST.
type SubscriptionRenewalError struct {
	Message   string
	Uncertain bool
	Status    int
}

func (e *SubscriptionRenewalError) Error() string { return e.Message }

func SubscriptionRenewalOutcomeUncertain(err error) bool {
	var e *SubscriptionRenewalError
	return errors.As(err, &e) && e.Uncertain
}

// SetChatGPTSubscriptionAutoRenew sends exactly one POST through subscription
// egress. The cancellation endpoint only returns an acknowledgement, so callers
// must not replace the saved dates or pretend a complete query just succeeded.
func SetChatGPTSubscriptionAutoRenew(ctx context.Context, account *auth.Account, proxyURL string, enabled bool) error {
	reject := func(message string) error { return &SubscriptionRenewalError{Message: message} }
	if account == nil || account.GetAccessToken() == "" {
		return reject("缺少原生账号授权，请先更新授权")
	}
	token, workspace := account.GetAccessToken(), account.EffectiveAccountID()
	if workspace == "" || strings.HasPrefix(workspace, "user-") {
		if info := auth.ParseAccessToken(token); info != nil {
			workspace = info.ChatGPTAccountID
		}
	}
	if workspace == "" || strings.HasPrefix(workspace, "user-") {
		return reject("缺少有效的账号工作区 ID")
	}
	if info := auth.ParseAccessToken(token); info != nil && !info.ExpiresAt.IsZero() && time.Until(info.ExpiresAt) < time.Minute {
		return reject("账号授权即将到期，请先刷新账号授权后再操作")
	}
	proxyURL = auth.PurposeProxyURL(auth.ProxySubscription, proxyURL, account)
	if proxyURL != "" {
		if _, err := security.ParseProxyURL(proxyURL); err != nil {
			return reject("订阅代理配置无效，本次未直连上游")
		}
	}
	endpoint := ChatGPTSubscriptionsURL
	if subscriptionsURLForTest != "" {
		endpoint = subscriptionsURLForTest
	}
	path := "/cancel"
	if enabled {
		path = "/renew"
	}
	target, resinClient, viaResin := purposeMaintenanceTarget(auth.ProxySubscription, account, strings.TrimRight(endpoint, "/")+path)
	if proxyURL == "" && !viaResin {
		return reject("自动续费操作需要可用的订阅代理，请先配置账号代理")
	}
	var client http.Client
	switch {
	case resinClient != nil:
		client = *resinClient
	case subscriptionsURLForTest != "":
		client.Transport = newCodexStandardTransport(proxyURL)
		defer client.CloseIdleConnections()
	default:
		client = *getMaintenanceClient(account, proxyURL, maintenancePurposeSubscription, true)
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	body, _ := json.Marshal(map[string]string{"account_id": workspace})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return reject("无法构造订阅操作请求")
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("ChatGPT-Account-Id", workspace)
	applySubscriptionHeaders(req, account, subscriptionHeadersCodex)
	if viaResin {
		req.Header.Set("X-Resin-Account", ResinAccountID(account))
	}
	resp, err := client.Do(req)
	if err != nil {
		return &SubscriptionRenewalError{Message: "操作结果未确认，请先手动刷新订阅状态；本次未自动重试", Uncertain: true}
	}
	defer resp.Body.Close()
	response, readErr := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		message := fmt.Sprintf("上游拒绝自动续费操作（HTTP %d），请检查账号订阅状态", resp.StatusCode)
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			message = "原生账号授权已失效，请先刷新账号授权后再操作"
		case http.StatusNotFound:
			message = "上游未找到可操作的活跃订阅，请在官方订阅页面处理"
		case http.StatusTooManyRequests:
			message = "上游限制了操作频率，请稍后再试；本次未自动重试"
		}
		return &SubscriptionRenewalError{Message: message, Status: resp.StatusCode, Uncertain: resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusConflict}
	}
	if readErr != nil || len(response) > 64<<10 {
		return &SubscriptionRenewalError{Message: "上游已接收操作但响应读取失败，请手动刷新订阅状态", Uncertain: true}
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return &SubscriptionRenewalError{Message: "上游尚未明确完成操作，请手动刷新订阅状态", Uncertain: true}
	}
	if len(bytes.TrimSpace(response)) == 0 && resp.StatusCode == http.StatusNoContent {
		return nil
	}
	var result map[string]json.RawMessage
	if json.Unmarshal(response, &result) != nil || result == nil {
		return &SubscriptionRenewalError{Message: "上游操作响应格式无法确认，请手动刷新订阅状态", Uncertain: true}
	}
	if raw := result["error"]; len(raw) > 0 && string(raw) != "null" {
		return &SubscriptionRenewalError{Message: "上游未确认操作成功，请手动刷新订阅状态", Uncertain: true}
	}
	if raw, exists := result["success"]; exists && string(bytes.TrimSpace(raw)) != "true" {
		return &SubscriptionRenewalError{Message: "上游未确认操作成功，请手动刷新订阅状态", Uncertain: true}
	}
	if raw := result["detail"]; len(raw) > 0 && string(raw) != "null" {
		return &SubscriptionRenewalError{Message: "上游未明确确认操作成功，请手动刷新订阅状态", Uncertain: true}
	}
	if raw, exists := result["will_renew"]; exists {
		var actual bool
		if json.Unmarshal(raw, &actual) != nil || string(raw) == "null" || actual != enabled {
			return &SubscriptionRenewalError{Message: "上游返回的续费状态与操作不一致，请手动刷新订阅状态", Uncertain: true}
		}
	}
	return nil
}
