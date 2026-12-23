package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const siwcTestResultKey = "siwc_test_result"

var errSIWCNoTestModels = errors.New("此 SIWC 账号暂无可用模型，请先同步模型清单或重新授权")

func siwcTestModelAuthorizationFailure(err error) bool {
	var authorization *auth.SIWCTestModelAuthorizationError
	return errors.Is(err, errSIWCNoTestModels) || errors.As(err, &authorization)
}

func siwcTestAuthorizationRejected(status int, body []byte) bool {
	return siwcTestFailureKind(status, body) != ""
}

func siwcTestFailureKind(status int, body []byte) string {
	for _, path := range []string{"error.code", "response.error.code", "response.status_details.error.code", "detail.code", "detail.error_code", "code", "error_code"} {
		if kind := siwcTestFailureCodeKind(gjson.GetBytes(body, path).String()); kind != "" {
			return kind
		}
	}
	if status == http.StatusUnauthorized {
		return auth.SIWCTestFailureAuthorization
	}
	return ""
}

func siwcTestAuthorizationCode(code string) bool {
	return siwcTestFailureCodeKind(code) != ""
}

func siwcTestFailureCodeKind(code string) string {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "subscription_sharing_user_not_eligible":
		return auth.SIWCTestFailureUnavailable
	case "chatpass_v2_scope_not_authorized", "siwc_plan_usage_not_granted", "siwc_reauthorization_required", "invalid_grant", "invalid_api_key", "invalid_token":
		return auth.SIWCTestFailureAuthorization
	}
	return ""
}

func observeSIWCTestFailure(c *gin.Context, resp *http.Response, body []byte) {
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	if value, exists := c.Get(siwcTestResultKey); exists {
		result := value.(*siwcTestResult)
		result.markAuthorizationFailure(siwcTestFailureKind(status, body))
		if proxy.IsSIWCUsageLimit429(resp, body) {
			result.Status = "rate_limited"
		}
	}
}

func formatSIWCTestHTTPError(account *auth.Account, status int, body []byte, fallback string) string {
	// Redact before preview truncation so a boundary cannot leave a token prefix.
	clean := sanitizeCodexTestText(string(body), codexTestSecrets(account))
	detail := formatUpstreamTestError([]byte(clean), fallback)
	return fmt.Sprintf("上游返回 %d: %s", status, security.SafeTruncate(detail, 2048))
}

type siwcTestContextKey struct{}

func observeSIWCTestError(ctx context.Context, err error) {
	result, _ := ctx.Value(siwcTestContextKey{}).(*siwcTestResult)
	if result == nil || err == nil {
		return
	}
	if code := int(ws.CloseStatus(err)); code > 0 {
		result.CloseCode = code
	}
	if info := proxy.SIWCErrorDiagnostic(err); info != nil {
		result.Transport, result.HTTPStatus = info.Transport, info.HTTPStatus
		result.markAuthorizationFailure(siwcTestFailureKind(info.HTTPStatus, nil))
	}
	var credentialError *auth.SIWCUpstreamError
	if errors.As(err, &credentialError) {
		result.markAuthorizationFailure(siwcTestFailureKind(credentialError.Status, nil))
		result.markAuthorizationFailure(siwcTestFailureCodeKind(credentialError.Code))
	}
	var requestError *proxy.Error
	if errors.As(err, &requestError) {
		result.markAuthorizationFailure(siwcTestFailureCodeKind(requestError.Code))
		if (requestError.HTTPStatus == 0 || requestError.HTTPStatus == http.StatusTooManyRequests) && requestError.Code == proxy.SIWCUsageLimitErrorCode && (result.HTTPStatus == 0 || result.HTTPStatus == 101 || result.HTTPStatus == 200 || result.HTTPStatus == 429) {
			result.Status = "rate_limited"
		}
	}
}

func (h *Handler) executeSIWCConnectionTest(ctx context.Context, account *auth.Account, body []byte, proxyURL string) (*http.Response, error) {
	ctx = auth.WithSIWCManualTest(ctx)
	if h.executeSIWCTest != nil {
		return h.executeSIWCTest(ctx, account, body, proxyURL)
	}
	return proxy.ExecuteSIWCAccountTest(ctx, h.store, account, body, proxyURL)
}

// Keep the historical test independent of quota samples and the resettable
// route authorization fence, so resetting state does not erase test evidence.
type siwcTestResult struct {
	QuotaChecked         bool   `json:"quota_checked,omitempty"`
	AuthorizationFailure bool   `json:"-"`
	FailureKind          string `json:"failure_kind,omitempty"`
	AgentOnly            bool   `json:"-"`
	Status               string `json:"status"`
	At                   string `json:"at"`
	Model                string `json:"model"`
	Transport            string `json:"transport,omitempty"`
	HTTPStatus           int    `json:"http_status,omitempty"`
	CloseCode            int    `json:"websocket_close_code,omitempty"`
	Error                string `json:"error,omitempty"`
}

func (r *siwcTestResult) markAuthorizationFailure(kind string) {
	if kind == "" {
		return
	}
	r.AuthorizationFailure = true
	if kind == auth.SIWCTestFailureUnavailable || r.FailureKind == "" {
		r.FailureKind = kind
	}
}

func (r *siwcTestResult) authorizationFailureStatus() string {
	if r.FailureKind == auth.SIWCTestFailureUnavailable {
		return "siwc_unavailable"
	}
	return "banned"
}

func parseSIWCTestResult(raw string) *siwcTestResult {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var result siwcTestResult
	if json.Unmarshal([]byte(raw), &result) != nil || result.Status == "" {
		return nil
	}
	// Correct only old display records. New tests use the untruncated event.
	if !result.QuotaChecked && result.Status == "failed" && strings.Contains(result.Error, proxy.SIWCUsageLimitErrorCode) {
		if _, raw, ok := strings.Cut(result.Error, "\n\n上游事件:\n"); ok && proxy.IsSIWCQuotaTestPreview(result.HTTPStatus, raw) {
			result.Status = "rate_limited"
		}
	}
	// Reclassify legacy test evidence without rewriting it or recreating a reset fence.
	if result.Status == "banned" || result.Status == "siwc_unavailable" {
		result.FailureKind = auth.NormalizeSIWCTestFailureKind(result.FailureKind, result.Error)
		if result.FailureKind == auth.SIWCTestFailureUnavailable {
			result.Status = "siwc_unavailable"
		}
	}
	return &result
}

// A forced administrator test must not ban or recover an independent
// production route. This does not affect which test the operator can run.
func testTargetsActiveRoute(account *auth.Account, sw bool) bool {
	return !account.IsSIWC() || sw == account.UsesSIWCInference()
}

// A stream may report the child rejection while the response is being read.
// Check at the end, before recordSIWCTest persists its parent-level verdict.
func scopeSIWCTestRejection(result *siwcTestResult, resp *http.Response) {
	if result != nil && resp != nil && resp.Request != nil && auth.SIWCAgentCredentialRejected(resp.Request.Context()) {
		result.AgentOnly = true
	}
}

func (h *Handler) beginSIWCTest(c *gin.Context, account *auth.Account, model string) func() {
	result := &siwcTestResult{Model: model, Status: "failed", Error: "测试未成功完成", AgentOnly: strings.TrimSpace(c.Query("siwc_registration_id")) != ""}
	c.Set(siwcTestResultKey, result)
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), siwcTestContextKey{}, result))
	return func() { h.recordSIWCTest(account, result) }
}

func observeSIWCTestEvent(c *gin.Context, event testEvent) {
	v, exists := c.Get(siwcTestResultKey)
	if !exists {
		return
	}
	result := v.(*siwcTestResult)
	if event.Type == "error" {
		if result.Status != "rate_limited" {
			result.Status = "failed"
		}
		result.Error = event.Error
	}
	if event.Type == "test_complete" && event.Success {
		result.Status, result.Error = "success", ""
	}
	if d := event.CodexDiagnostics; d != nil {
		result.Transport, result.HTTPStatus, result.CloseCode = d.Transport, d.HTTPStatus, d.WebsocketCloseCode
	}
}

func (h *Handler) recordSIWCTest(account *auth.Account, result *siwcTestResult) {
	if h == nil || h.db == nil || account == nil || result == nil {
		return
	}
	result.At = time.Now().UTC().Format(time.RFC3339Nano)
	if result.AuthorizationFailure {
		if result.Error == "" {
			result.Error = "SIWC 授权测试失败，请重新测试或重置状态"
		}
		result.FailureKind = auth.NormalizeSIWCTestFailureKind(result.FailureKind, result.Error)
		result.Status = result.authorizationFailureStatus()
	}
	result.QuotaChecked = result.Status == "failed" && strings.Contains(result.Error, proxy.SIWCUsageLimitErrorCode)
	result.Error = security.SafeTruncate(security.SanitizeLog(sanitizeCodexTestText(strings.TrimSpace(result.Error), codexTestSecrets(account))), 500)
	b, err := json.Marshal(result)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	updates := map[string]interface{}{siwcTestResultKey: string(b)}
	if result.AuthorizationFailure && !result.AgentOnly {
		updates[auth.SIWCTestAuthorizationErrorKey] = result.Error
		updates[auth.SIWCTestFailureKindKey] = result.FailureKind
	} else if result.Status == "success" && !result.AgentOnly {
		updates[auth.SIWCTestAuthorizationErrorKey] = ""
		updates[auth.SIWCTestFailureKindKey] = ""
	}
	if err := h.db.UpdateCredentials(ctx, account.ID(), updates); err != nil {
		log.Printf("[账号 %d] 保存 SIWC 测试结果失败: %v", account.ID(), err)
		return
	}
	if message, changed := updates[auth.SIWCTestAuthorizationErrorKey].(string); changed {
		h.store.ApplySIWCTestFailure(account, message, updates[auth.SIWCTestFailureKindKey].(string))
	}
	h.invalidateAccountSnapshotCaches()
}
