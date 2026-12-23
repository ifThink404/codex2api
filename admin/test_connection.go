package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/codex2api/internal/upstreamprivacy"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

var batchTestAccountTimeout = 30 * time.Second
var batchTestWhamTimeout = 5 * time.Second

// testEvent SSE 测试事件
type testEvent struct {
	Type        string `json:"type"`              // test_start | content | diagnostics | test_complete | error
	Text        string `json:"text,omitempty"`    // 内容文本
	Model       string `json:"model,omitempty"`   // 测试模型
	Success     bool   `json:"success,omitempty"` // 是否成功
	Error       string `json:"error,omitempty"`   // 错误信息
	RateLimited bool   `json:"rate_limited,omitempty"`
	// diagnostics 事件按渠道携带各自形态的诊断对象:Claude 原生 Messages 测连用
	// diagnostics,Codex/Responses 测连用 codex_diagnostics,两者不会同时出现。
	Diagnostics      *claudeTestDiagnostics `json:"diagnostics,omitempty"`
	CodexDiagnostics *codexTestDiagnostics  `json:"codex_diagnostics,omitempty"`
}

type responsesTerminalOutcome uint8

const (
	responsesTerminalUnknown responsesTerminalOutcome = iota
	responsesTerminalSuccess
	responsesTerminalFailed
	responsesTerminalUsageLimited
)

func classifyResponsesTerminalEvent(data []byte) responsesTerminalOutcome {
	switch gjson.GetBytes(data, "type").String() {
	case "response.completed":
		status := strings.ToLower(strings.TrimSpace(gjson.GetBytes(data, "response.status").String()))
		if status != "failed" && status != "incomplete" {
			return responsesTerminalSuccess
		}
	case "response.failed", "response.error", "response.incomplete", "error":
	default:
		return responsesTerminalUnknown
	}
	if responsesTestQuotaFailure(nil, data, true) {
		return responsesTerminalUsageLimited
	}
	return responsesTerminalFailed
}

func responsesTestQuotaFailure(resp *http.Response, data []byte, allowNative bool) bool {
	if proxy.IsSIWCUsageLimitError(data) {
		return proxy.IsSIWCUsageLimit429(resp, data)
	}
	return allowNative && proxy.IsUsageLimitReachedError(data)
}

func (h *Handler) applyResponsesUsageLimitFailure(account *auth.Account, resp *http.Response, model string, payload []byte) bool {
	if h == nil || h.store == nil || account == nil {
		return false
	}
	if account.IsSIWC() && proxy.IsSIWCUsageLimitError(payload) {
		if !proxy.IsSIWCUsageLimit429(resp, payload) {
			return false
		}
	} else if account.UsesSIWCInference() || !proxy.IsUsageLimitReachedError(payload) {
		return false
	}
	proxy.Apply429Cooldown(h.store, account, payload, resp, model)
	return true
}

// TestConnection 测试账号连接（SSE 流式返回）
// GET /api/admin/accounts/:id/test
func (h *Handler) TestConnection(c *gin.Context) {
	c.Writer = testResponseWriter{c.Writer}
	idStr := c.Param("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的账号 ID"})
		return
	}

	// 查找运行时账号；回收站中的账号不在运行时池，构建临时账号做连通性
	// 测试（不参与调度，测试结果不回写账号状态）。
	account := h.store.FindByID(id)
	isTransient := false
	if account == nil {
		transient, buildErr := h.store.BuildTransientAccountByID(c.Request.Context(), id)
		if buildErr != nil || transient == nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "账号不在运行时池中"})
			return
		}
		account = transient
		isTransient = true
	}
	registrationID := strings.TrimSpace(c.Query("siwc_registration_id"))
	mode := strings.ToLower(strings.TrimSpace(c.Query("test_mode")))
	if registrationID != "" {
		if isTransient || h.db == nil || (mode != "" && mode != "auto" && mode != "siwc") {
			c.JSON(http.StatusBadRequest, gin.H{"error": "智能体测试仅支持已加载账号的 SIWC 路径"})
			return
		}
		parentID, lookupErr := h.db.SIWCAccountID(c.Request.Context(), registrationID)
		if lookupErr != nil || parentID != id {
			c.JSON(http.StatusBadRequest, gin.H{"error": "智能体不属于此账号或已不存在"})
			return
		}
		agents, _ := account.SIWCAgentSnapshots()
		loaded := false
		for _, agent := range agents {
			if agent.ID == registrationID {
				loaded = true
				break
			}
		}
		if !loaded {
			c.JSON(http.StatusBadRequest, gin.H{"error": "智能体尚未加载，请刷新账号后测试"})
			return
		}
		mode = "siwc"
	}
	testContext, modeErr := proxy.WithCodexTestMode(c.Request.Context(), mode)
	if modeErr == nil {
		modeErr = proxy.ValidateCodexTestMode(testContext, account)
	}
	if modeErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": modeErr.Error()})
		return
	}
	if registrationID != "" {
		testContext = auth.WithSIWCRegistration(testContext, registrationID)
	}
	c.Request = c.Request.WithContext(testContext)
	// 连接测试虽是 SSE GET，却会写入未授权、错误、限流或恢复状态。等流结束后
	// 再失效列表/分析快照，避免账号页继续把已判定的 401 账号显示为“未采样”。
	if !isTransient {
		defer h.invalidateAccountSnapshotCaches()
	}

	isClaudeAccount := account.IsClaudeOAuth()
	// Antigravity 也归在 relay 风格里，但上游是 Cloud Code v1internal 信封，
	// 须走专属执行器（内含多端点回退与 429/503 配额语义），不能落到通用 relay 路径。
	isAntigravityAccount := account.IsAntigravityAPI()
	isOpenAIResponsesAccount := account.IsRelayStyle() && !isClaudeAccount && !isAntigravityAccount
	// Agent Identity 无 AT，凭私钥动态签名，跳过 AT 预检（请求走 Codex 执行器动态签名）。
	if !isOpenAIResponsesAccount && !isAntigravityAccount && !account.IsCodexAgentIdentity() && !proxy.RequestUsesSIWC(testContext, account, "") && account.GetAccessToken() == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "账号没有可用的 Access Token，请先刷新"})
		return
	}
	// Antigravity OAuth 号的 AT 会过期；测连前若已无 AT，先用 RT 换一次，
	// 让操作者看到的是推理结果而不是必然的 401。回收站里的临时账号不回写凭据。
	if isAntigravityAccount && !isTransient && account.AntigravityAuthKind() == auth.AntigravityAuthKindOAuth {
		if _, bearer := account.AntigravityCredentials(); bearer == "" {
			if refreshErr := h.store.RefreshAntigravityAccount(c.Request.Context(), account); refreshErr != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Antigravity 账号没有可用的 Access Token，刷新失败: " + refreshErr.Error()})
				return
			}
		}
	}

	if !isTransient && proxy.RequestUsesSIWC(testContext, account, "") {
		defer h.beginSIWCTest(c, account, strings.TrimSpace(c.Query("model")))()
	}
	testModel, err := h.connectionTestModelForAccount(c.Request.Context(), account, strings.TrimSpace(c.Query("model")))
	if err != nil {
		if value, exists := c.Get(siwcTestResultKey); exists {
			result := value.(*siwcTestResult)
			result.Error, result.AuthorizationFailure = err.Error(), siwcTestModelAuthorizationFailure(err)
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if registrationID != "" && !account.SIWCAgentSupportsModel(registrationID, testModel) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "所选智能体不支持此模型，请获取该智能体的模型后重试"})
		return
	}

	// 设置 SSE 响应头
	if value, exists := c.Get(siwcTestResultKey); exists {
		value.(*siwcTestResult).Model = testModel
	}
	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")
	c.Writer.Flush()

	// 发送 test_start
	sendTestEvent(c, testEvent{Type: "test_start", Model: testModel})

	// 回收站账号：记录最近测试结果；restore_on_success=true 时测试通过自动恢复。
	restoreOnSuccess := isTransient && strings.EqualFold(strings.TrimSpace(c.Query("restore_on_success")), "true")
	transientOutcome := "failed"
	if isTransient {
		defer func() {
			h.persistRecycleBinTestResult(id, transientOutcome)
		}()
	}

	// 构建最小测试请求体（参考 sub2api createOpenAITestPayload）
	claudeSecurityCfg := h.store.ClaudeSecurityConfig()
	payload, payloadErr := h.buildAccountConnectionTestPayload(c.Request.Context(), account, testModel, claudeSecurityCfg)
	if payloadErr != nil {
		sendTestEvent(c, testEvent{Type: "error", Error: payloadErr.Error()})
		return
	}
	claudeFingerprintMode := ""
	if isClaudeAccount {
		claudeFingerprintMode = account.EffectiveClaudeFingerprintMode(h.store.ClaudeFingerprintModeDefault())
	}

	// 发送请求
	isSIWCTest := proxy.RequestUsesSIWC(c.Request.Context(), account, testModel)
	updateAccountHealth := !isTransient && testTargetsActiveRoute(account, isSIWCTest)
	start := time.Now()
	var resp *http.Response
	var reqErr error
	var swBefore auth.SIWCUsageResetCheckpoint
	if isSIWCTest {
		swBefore = account.CaptureSIWCUsageReset()
		resp, reqErr = h.executeSIWCConnectionTest(c.Request.Context(), account, payload, h.store.ResolveProxyForAccount(account))
		observeSIWCTestError(c.Request.Context(), reqErr)
	} else if isClaudeAccount {
		resp, reqErr = proxy.ExecuteClaudeMessagesRequest(c.Request.Context(), account, payload, h.store.ResolveProxyForAccount(account), c.Request.Header.Clone(), claudeFingerprintMode, claudeSecurityCfg)
	} else if isAntigravityAccount {
		resp, reqErr = h.executeAntigravityConnectionTest(c.Request.Context(), account, testModel, payload, h.store.ResolveProxyForAccount(account), updateAccountHealth)
	} else if isOpenAIResponsesAccount {
		resp, reqErr = proxy.ExecuteRelayStyleRequest(proxy.WithCodexAccountTestRawResponse(c.Request.Context(), account), account, payload, h.store.ResolveProxyForAccount(account), nil)
	} else {
		resp, reqErr = proxy.ExecuteRequest(h.codexAccountTestContext(c.Request.Context(), account), account, payload, proxy.ResolveExplicitSessionID(nil, payload), h.store.ResolveProxyForAccount(account), "", nil, nil)
	}
	if reqErr != nil {
		event := testEvent{Type: "error", Error: fmt.Sprintf("请求失败: %s", reqErr.Error())}
		if isClaudeAccount {
			event.Diagnostics = newClaudeTestRecorder(nil, testModel, claudeFingerprintMode, account.GetAccessToken(), start).finish()
			event.Error = sanitizeClaudeTestText(event.Error, account.GetAccessToken())
		} else {
			failed := newCodexTestRecorder(nil, testModel, account, start)
			failed.transportFailure(reqErr)
			event.CodexDiagnostics = failed.finish()
			event.Error = sanitizeCodexTestText(event.Error, failed.secrets)
		}
		sendTestEvent(c, event)
		return
	}
	defer resp.Body.Close()
	if result, ok := c.Request.Context().Value(siwcTestContextKey{}).(*siwcTestResult); ok {
		defer scopeSIWCTestRejection(result, resp)
	}
	if isClaudeAccount {
		h.handleClaudeConnectionTest(c, account, resp, testModel, start, claudeFingerprintMode, isTransient, restoreOnSuccess, &transientOutcome, id)
		return
	}

	// Codex/Responses 测连诊断:拿到响应头即先推一帧(状态码、用量窗口头),流结束后
	// 再补最终帧(耗时、终态、usage、正文预览)。最终帧在终止事件之后,客户端要读到
	// SSE 关闭再刷新账号快照。
	recorder := newCodexTestRecorder(resp, testModel, account, start)
	defer func() { sendTestEvent(c, testEvent{Type: "diagnostics", CodexDiagnostics: recorder.finish()}) }()
	sendTestEvent(c, testEvent{Type: "diagnostics", CodexDiagnostics: recorder.details})

	if resp.StatusCode != http.StatusOK {
		if !isSIWCTest && !isOpenAIResponsesAccount && !isAntigravityAccount && updateAccountHealth {
			proxy.SyncCodexUsageState(h.store, account, resp)
		}
		errBody, _ := io.ReadAll(resp.Body)
		recorder.observe(errBody)
		observeSIWCTestFailure(c, resp, errBody)
		errMsg := fmt.Sprintf("上游返回 %d: %s", resp.StatusCode, truncate(string(errBody), 500))
		if updateAccountHealth && (resp.Request == nil || !auth.SIWCAgentCredentialRejected(resp.Request.Context())) {
			switch resp.StatusCode {
			case http.StatusUnauthorized:
				h.store.MarkCooldownWithError(account, 24*time.Hour, "unauthorized", errMsg)
			case http.StatusPaymentRequired:
				// 测连 402 是账号侧计费/工作区拒绝，标成错误，避免继续显示成「未采样」。
				if proxy.IsDeactivatedWorkspaceError(errBody) {
					h.store.MarkDeactivatedWorkspace(account, errMsg)
				} else {
					h.store.MarkError(account, errMsg)
				}
			case http.StatusForbidden:
				if proxy.IsAgentRuntimeDeletedError(errBody) {
					h.store.MarkCooldownWithErrorExactDuration(account, 24*time.Hour, "unauthorized", errMsg)
				} else if proxy.IsDeactivatedWorkspaceError(errBody) {
					h.store.MarkDeactivatedWorkspace(account, errMsg)
				}
			case http.StatusTooManyRequests:
				// Grok 虽是 relay 风格，但有自己的免费额度语义（free-usage-exhausted → 24h），
				// 不能并入"relay 一律 1 分钟 rate_limited"，否则耗尽会被标成短冷却、1 分钟即恢复。
				// Antigravity 的 429 带 Google 结构化配额状态，按（账号,模型）冷却并取上游重试提示。
				if isAntigravityAccount {
					proxy.ApplyAntigravityCooldown(h.store, account, resp.StatusCode, errBody, resp, testModel)
				} else if isOpenAIResponsesAccount && !account.IsGrokAPI() {
					h.store.MarkCooldown(account, time.Minute, "rate_limited")
				} else {
					proxy.Apply429Cooldown(h.store, account, errBody, resp, testModel)
				}
			case http.StatusServiceUnavailable:
				// Cloud Code 用 503 表达共享容量耗尽（MODEL_CAPACITY_EXHAUSTED），只做模型级短冷却。
				if isAntigravityAccount {
					proxy.ApplyAntigravityCooldown(h.store, account, resp.StatusCode, errBody, resp, testModel)
				}
			}
		}
		// 429 限流代表账号有效、只是被限流，不计为失败。
		if isTransient && resp.StatusCode == http.StatusTooManyRequests {
			transientOutcome = "rate_limited"
		}
		sendTestEvent(c, testEvent{Type: "error", Error: errMsg})
		return
	}

	var usageState proxy.CodexUsageSyncResult
	// Antigravity 没有 x-codex-* 用量头，跳过 Codex 用量同步。
	if !isSIWCTest && !isOpenAIResponsesAccount && !isAntigravityAccount && (isTransient || updateAccountHealth) {
		usageStore := h.store
		if isTransient {
			usageStore = nil // 临时账号只读取用量头用于展示，不写入存储
		}
		usageState = proxy.SyncCodexUsageState(usageStore, account, resp)
		if updateAccountHealth && (resp.Request == nil || !auth.SIWCAgentCredentialRejected(resp.Request.Context())) {
			applyUsageLimitedTestState(h.store, account, usageState)
		}
		if msg, limited := formatUsageLimitedTestError(usageState); limited {
			// 用量耗尽属于限流类，不计为失败。
			if isTransient {
				transientOutcome = "rate_limited"
			}
			sendTestEvent(c, testEvent{Type: "error", Error: msg})
			return
		}
	}

	// 解析 SSE 流
	hasContent := false
	gotTerminal := false
	sentTerminal := false
	var lastUpstreamEvent []byte
	emitContent := func(text string) {
		hasContent = true
		recorder.contentReceived()
		sendTestEvent(c, testEvent{Type: "content", Text: text})
	}
	readErr := proxy.ReadSSEStream(resp.Body, func(data []byte) bool {
		lastUpstreamEvent = append(lastUpstreamEvent[:0], data...)
		recorder.observe(data)
		eventType := gjson.GetBytes(data, "type").String()

		switch eventType {
		case "response.output_text.delta":
			delta := gjson.GetBytes(data, "delta").String()
			if delta != "" {
				emitContent(delta)
			}
		case "response.output_text.done":
			if !hasContent {
				text := gjson.GetBytes(data, "text").String()
				if text != "" {
					emitContent(text)
				}
			}
		case "response.content_part.done":
			if !hasContent {
				text := gjson.GetBytes(data, "part.text").String()
				if text != "" {
					emitContent(text)
				}
			}
		case "response.output_item.done":
			if !hasContent {
				text := extractOutputItemText(gjson.GetBytes(data, "item"))
				if text != "" {
					emitContent(text)
				}
			}
		case "response.completed":
			gotTerminal = true
			if status := gjson.GetBytes(data, "response.status").String(); status == "failed" || status == "incomplete" {
				observeSIWCTestFailure(c, nil, data)
				sentTerminal = true
				if updateAccountHealth && (resp.Request == nil || !auth.SIWCAgentCredentialRejected(resp.Request.Context())) {
					h.applyResponsesUsageLimitFailure(account, resp, testModel, data)
				}
				if isTransient && proxy.IsUsageLimitReachedError(data) {
					transientOutcome = "rate_limited"
				}
				sendTestEvent(c, testEvent{Type: "error", Error: formatUpstreamTestError(data, "上游返回 "+status)})
				return false
			}
			if !hasContent {
				text := extractCompletedOutputText(data)
				if text != "" {
					emitContent(text)
				}
			}
			if !hasContent {
				sentTerminal = true
				sendTestEvent(c, testEvent{Type: "error", Error: formatNoOutputUpstreamError(data)})
				return false
			}
			// 测试成功即重置失败/冷却状态，用量限制由调度器自行判断；
			// 临时账号（回收站）不回写任何调度状态。
			if updateAccountHealth && (isOpenAIResponsesAccount || usageState.UsageWindowLimitsIgnored || (!usageState.Premium5hRateLimited && (!usageState.HasUsage7d || usageState.UsagePct7d < 100))) {
				if isSIWCTest {
					if resp.Request == nil || !auth.SIWCAgentCredentialRejected(resp.Request.Context()) {
						h.store.RecordSIWCManualTestSuccess(account, swBefore, registrationID != "")
					}
				} else {
					h.store.RecordManualTestSuccess(account, time.Since(start))
				}
			}
			if isTransient {
				transientOutcome = "success"
				if restoreOnSuccess {
					restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 5*time.Second)
					restoreErr := h.restoreAccountByID(restoreCtx, id)
					restoreCancel()
					if restoreErr != nil {
						sendTestEvent(c, testEvent{Type: "content", Text: "\n\n--- 自动恢复失败: " + restoreErr.Error() + " ---"})
					}
				}
			}
			duration := time.Since(start).Milliseconds()
			sendTestEvent(c, testEvent{
				Type: "content",
				Text: fmt.Sprintf("\n\n--- 耗时 %dms ---", duration),
			})
			sendTestEvent(c, testEvent{Type: "test_complete", Success: true})
			sentTerminal = true
			return false
		case "response.failed", "response.incomplete":
			observeSIWCTestFailure(c, nil, data)
			gotTerminal = true
			sentTerminal = true
			if updateAccountHealth && (resp.Request == nil || !auth.SIWCAgentCredentialRejected(resp.Request.Context())) {
				h.applyResponsesUsageLimitFailure(account, resp, testModel, data)
			}
			if isTransient && proxy.IsUsageLimitReachedError(data) {
				transientOutcome = "rate_limited"
			}
			sendTestEvent(c, testEvent{Type: "error", Error: formatUpstreamTestError(data, "上游返回 response.failed")})
			return false
		case "error", "response.error":
			observeSIWCTestFailure(c, nil, data)
			gotTerminal = true
			sentTerminal = true
			if updateAccountHealth && (resp.Request == nil || !auth.SIWCAgentCredentialRejected(resp.Request.Context())) {
				h.applyResponsesUsageLimitFailure(account, resp, testModel, data)
			}
			if isTransient && proxy.IsUsageLimitReachedError(data) {
				transientOutcome = "rate_limited"
			}
			sendTestEvent(c, testEvent{Type: "error", Error: formatUpstreamTestError(data, "上游返回 error 事件")})
			return false
		}
		return true
	})

	if readErr != nil && !sentTerminal {
		recorder.transportFailure(readErr)
		sendTestEvent(c, testEvent{Type: "error", Error: "读取上游流失败: " + sanitizeCodexTestText(readErr.Error(), recorder.secrets)})
		return
	}
	if !gotTerminal && !sentTerminal {
		sendTestEvent(c, testEvent{Type: "error", Error: formatMissingTerminalUpstreamError(lastUpstreamEvent)})
	}
}

func buildConnectionTestPayload(store *auth.Store, model string) []byte {
	content := auth.DefaultTestContent
	if store != nil {
		content = store.GetTestContent()
	}
	// 多行内容按行随机抽取 + 变量展开（issue #320），减少批量账号
	// 共用同一句测活内容的指纹特征。单行配置行为不变。
	return buildTestPayloadWithContent(model, auth.RenderTestContent(content))
}

// buildClaudeConnectionTestPayload builds the native Anthropic Messages
// shape used by Claude OAuth accounts. Keeping this separate from the
// Responses test payload prevents an imported Claude token from ever being
// sent through an OpenAI-shaped probe.
func buildClaudeConnectionTestPayload(store *auth.Store, model string, securityCfg auth.ClaudeSecurityConfig) []byte {
	content := auth.DefaultTestContent
	if store != nil {
		content = store.GetTestContent()
	}
	return buildClaudeConnectionTestPayloadWithContent(model, auth.RenderTestContent(content), securityCfg)
}

// buildAccountConnectionTestPayload 按账号渠道构造测连请求体：Claude 走原生 Messages
// 形状，其余走 Responses 形状；用户输入取渠道自定义测活内容，留空沿用全局。
func (h *Handler) codexAccountTestContext(ctx context.Context, account *auth.Account) context.Context {
	ctx = proxy.WithCodexAccountTestRawResponse(ctx, account)
	if h.db == nil {
		return proxy.WithCodexAccountTestIdentityStore(ctx, nil, account)
	}
	return proxy.WithCodexAccountTestIdentityStore(ctx, h.db, account)
}

func (h *Handler) buildAccountConnectionTestPayload(ctx context.Context, account *auth.Account, model string, securityCfg auth.ClaudeSecurityConfig) ([]byte, error) {
	content := h.connectionTestContentForAccount(ctx, account)
	if proxy.RequestUsesSIWC(ctx, account, model) {
		return buildTestPayloadWithContent(model, content), nil
	}
	if account != nil && account.IsClaudeOAuth() {
		return buildClaudeConnectionTestPayloadWithContent(model, content, securityCfg), nil
	}
	if account != nil && !account.IsRelayStyle() && !account.IsAntigravityAPI() {
		var identityStore proxy.CodexIdentityStore
		if h.db != nil {
			identityStore = h.db
		}
		sessionID, err := proxy.ResolveCodexAccountTestSessionID(ctx, identityStore, account)
		if err != nil {
			return nil, err
		}
		return buildCodexIndependentTestPayload(account, model, content, sessionID), nil
	}
	return withBriefTestInstructions(buildTestPayloadWithContent(model, content)), nil
}

func buildClaudeConnectionTestPayloadWithContent(model string, content string, securityCfg auth.ClaudeSecurityConfig) []byte {
	content = auth.NormalizeTestContent(content)
	maxTokens := claudeProbeTokenBudget(securityCfg)
	body, err := json.Marshal(map[string]interface{}{
		"model":      strings.TrimSpace(model),
		"max_tokens": maxTokens,
		"stream":     true,
		"messages": []map[string]interface{}{{
			"role":    "user",
			"content": content,
		}},
	})
	if err != nil {
		return []byte(fmt.Sprintf(`{"model":"claude-haiku-4-5","max_tokens":%d,"stream":true,"messages":[{"role":"user","content":"ping"}]}`, maxTokens))
	}
	return body
}

func (h *Handler) handleClaudeConnectionTest(
	c *gin.Context,
	account *auth.Account,
	resp *http.Response,
	testModel string,
	start time.Time,
	fingerprintMode string,
	isTransient bool,
	restoreOnSuccess bool,
	transientOutcome *string,
	id int64,
) {
	// For API Key accounts fingerprintMode already carries the account-level
	// client-identity emulation mode (empty = passthrough), so it is reported
	// as-is instead of being blanked.
	recorder := newClaudeTestRecorder(resp, testModel, fingerprintMode, account.GetAccessToken(), start)
	// The final diagnostics follow the terminal result; clients must drain the
	// SSE response before refreshing the invalidated account snapshot.
	defer func() { sendTestEvent(c, testEvent{Type: "diagnostics", Diagnostics: recorder.finish()}) }()
	if resp == nil {
		sendTestEvent(c, testEvent{Type: "error", Error: "Claude 上游未返回响应"})
		return
	}
	sendTestEvent(c, testEvent{Type: "diagnostics", Diagnostics: recorder.details})
	usageStore := h.store
	if isTransient {
		usageStore = nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, claudeTestBodyLimit+1))
		if len(body) > claudeTestBodyLimit {
			recorder.capture.truncated = true
		}
		recorder.observe(body)
		message := fmt.Sprintf("上游返回 %d: %s", resp.StatusCode, truncate(sanitizeClaudeTestText(string(body), recorder.accessToken), 500))
		creditsRequired := false
		if account.IsClaudeOAuth() {
			creditsRequired = syncClaudeTestUsageState(usageStore, account, testModel, resp, body)
			if creditsRequired {
				message = fmt.Sprintf("上游模型 %s 需要 usage credits，当前账号套餐不可用", testModel)
			}
		}
		if !isTransient && !creditsRequired {
			switch resp.StatusCode {
			case http.StatusUnauthorized:
				h.store.MarkCooldownWithError(account, 24*time.Hour, "unauthorized", message)
			case http.StatusPaymentRequired:
				if proxy.IsDeactivatedWorkspaceError(body) {
					h.store.MarkDeactivatedWorkspace(account, message)
				} else {
					h.store.MarkError(account, message)
				}
			case http.StatusForbidden:
				if proxy.IsDeactivatedWorkspaceError(body) {
					h.store.MarkDeactivatedWorkspace(account, message)
				}
			}
		}
		if isTransient && resp.StatusCode == http.StatusTooManyRequests && transientOutcome != nil {
			*transientOutcome = "rate_limited"
		}
		sendTestEvent(c, testEvent{Type: "error", Error: message})
		return
	}
	if account.IsClaudeOAuth() {
		proxy.SyncClaudeUsageState(usageStore, account, resp)
	}
	status, detail := readClaudeMessagesStreamObserved(c.Request.Context(), resp, func(text string) {
		if strings.TrimSpace(text) != "" {
			recorder.contentReceived()
			sendTestEvent(c, testEvent{Type: "content", Text: text})
		}
	}, recorder.observe)
	if status != "success" {
		if !isTransient {
			applyClaudeConnectionStreamFailure(h, account, testModel, status, detail, resp)
		}
		if status == "rate_limited" && transientOutcome != nil && isTransient {
			*transientOutcome = "rate_limited"
		}
		sendTestEvent(c, testEvent{Type: "error", Error: sanitizeClaudeTestText(detail, recorder.accessToken)})
		return
	}
	if !isTransient && claudeConnectionTestShouldPreserveUsageCooldown(account, resp) {
		// A native Messages response can carry a valid body while explicitly
		// reporting a rejected/exhausted quota window. It is not evidence that
		// the account recovered; never let the manual-test success path erase the
		// authoritative cooldown just created by the same response.
		sendTestEvent(c, testEvent{Type: "error", Error: "Claude 上游返回了有效响应，但账号仍处于配额/限流状态"})
		return
	}
	if isTransient && claudeConnectionTestShouldPreserveUsageCooldown(account, resp) {
		if transientOutcome != nil {
			*transientOutcome = "rate_limited"
		}
		sendTestEvent(c, testEvent{Type: "error", Error: "Claude 上游返回了有效响应，但账号仍处于配额/限流状态"})
		return
	}
	if isTransient {
		if transientOutcome != nil {
			*transientOutcome = "success"
		}
		if restoreOnSuccess {
			restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 5*time.Second)
			restoreErr := h.restoreAccountByID(restoreCtx, id)
			restoreCancel()
			if restoreErr != nil {
				sendTestEvent(c, testEvent{Type: "content", Text: "\n\n--- 自动恢复失败: " + restoreErr.Error() + " ---"})
			}
		}
	} else {
		h.store.RecordManualTestSuccess(account, time.Since(start))
	}
	// 显式复探成功:该模型此前的模型级冷却(如 credits_required)已不成立,立即解除,
	// 调度器无需等 30 分钟窗口自然到期。
	if err := h.store.RestoreClaudeAccountModel(c.Request.Context(), account, testModel); err != nil {
		sendTestEvent(c, testEvent{Type: "error", Error: "模型复探成功，但恢复模型清单失败"})
		return
	}
	if account.ClaudeModelWasRejected(testModel) || account.IsModelRateLimited(testModel) {
		h.store.ClearModelCooldown(account, testModel)
	}
	proxy.NoteClaudeGatedModelSuccess(h.store, account, testModel)
	sendTestEvent(c, testEvent{Type: "test_complete", Success: true})
}

// applyClaudeConnectionStreamFailure makes a body-only native error visible to
// the account scheduler. Anthropic may return HTTP 200 with an SSE error event,
// so the ordinary HTTP status handlers cannot establish a short cooldown.
func applyClaudeConnectionStreamFailure(h *Handler, account *auth.Account, model, status, detail string, resp *http.Response) {
	if h == nil || h.store == nil || account == nil || !account.IsClaudeOAuth() {
		return
	}
	switch status {
	case "rate_limited":
		if claudeConnectionDetailRequiresCredits(h.store, account, model, detail) {
			return
		}
		// The caller already synchronized response headers before consuming the
		// stream. Never replace a precise 5h/7d cooldown with the generic one
		// minute fallback when those headers were authoritative.
		if claudeResponseHasUsageLimitSignal(resp) {
			return
		}
		headers := make(http.Header)
		if resp != nil {
			if retryAfter := strings.TrimSpace(resp.Header.Get("Retry-After")); retryAfter != "" {
				headers.Set("Retry-After", retryAfter)
			}
		}
		proxy.SyncClaudeUsageState(h.store, account, &http.Response{StatusCode: http.StatusTooManyRequests, Header: headers})
	case "failed":
		lower := strings.ToLower(strings.TrimSpace(detail))
		if strings.Contains(lower, "authentication") || strings.Contains(lower, "unauthor") || strings.Contains(lower, "invalid token") || strings.Contains(lower, "invalid_token") {
			h.store.MarkCooldownWithError(account, 5*time.Minute, "unauthorized", "Claude 测试返回授权失败: "+truncate(detail, 300))
		}
	}
}

// syncClaudeTestUsageState keeps connection tests from turning a model-level
// credits_required response into an account-level cooldown. It returns true
// only when the response was handled as a model entitlement failure.
func syncClaudeTestUsageState(store *auth.Store, account *auth.Account, model string, resp *http.Response, body []byte) bool {
	if store == nil || account == nil || !account.IsClaudeOAuth() || resp == nil {
		return false
	}
	if proxy.HandleClaudeModelBillingRejection(store, account, model, resp.StatusCode, body) {
		return true
	}
	proxy.SyncClaudeUsageState(store, account, resp)
	return false
}

func claudeConnectionDetailRequiresCredits(store *auth.Store, account *auth.Account, model, detail string) bool {
	lower := strings.ToLower(strings.TrimSpace(detail))
	if !strings.Contains(lower, "credits_required") && !strings.Contains(lower, "usage credits") {
		return false
	}
	body := []byte(fmt.Sprintf(`{"error":{"details":{"error_code":"credits_required","model":%q}}}`, strings.TrimSpace(model)))
	return proxy.HandleClaudeModelBillingRejection(store, account, model, http.StatusTooManyRequests, body)
}

func claudeResponseHasUsageLimitSignal(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	status := strings.ToLower(strings.TrimSpace(resp.Header.Get("anthropic-ratelimit-unified-status")))
	if resp.StatusCode == http.StatusTooManyRequests || status == "rejected" {
		return true
	}
	claim := strings.ToLower(strings.TrimSpace(resp.Header.Get("anthropic-ratelimit-unified-representative-claim")))
	if claim != "five_hour" && claim != "five-hour" && claim != "5h" && claim != "seven_day" && claim != "seven-day" && claim != "7d" {
		return false
	}
	key := "anthropic-ratelimit-unified-5h-utilization"
	if claim == "seven_day" || claim == "seven-day" || claim == "7d" {
		key = "anthropic-ratelimit-unified-7d-utilization"
	}
	value, err := strconv.ParseFloat(strings.TrimSpace(resp.Header.Get(key)), 64)
	if err == nil && ((value <= 1.5 && value >= 1) || value >= 100) {
		return true
	}
	return false
}

func claudeConnectionTestShouldPreserveUsageCooldown(account *auth.Account, resp *http.Response) bool {
	if !claudeResponseHasUsageLimitSignal(resp) {
		return false
	}
	// The response headers/event are authoritative even for a transient account
	// that intentionally does not persist state. Returning true prevents a
	// rejected 200 body from being treated as a successful recovery and restored
	// into the active pool.
	if account == nil {
		return true
	}
	return true
}

// buildTestPayload 构建默认最小测试请求体
func buildTestPayload(model string) []byte {
	return withBriefTestInstructions(buildTestPayloadWithContent(model, auth.DefaultTestContent))
}

// buildTestPayloadWithContent 构建带自定义用户输入内容的最小测试请求体
func buildTestPayloadWithContent(model string, content string) []byte {
	content = auth.NormalizeTestContent(content)
	payload := []byte(`{}`)
	payload, _ = sjson.SetBytes(payload, "model", model)
	payload, _ = sjson.SetBytes(payload, "input", []map[string]any{
		{
			"role": "user",
			"content": []map[string]any{
				{
					"type": "input_text",
					"text": content,
				},
			},
		},
	})
	payload, _ = sjson.SetBytes(payload, "stream", true)
	payload, _ = sjson.SetBytes(payload, "store", false)
	return payload
}

func withBriefTestInstructions(payload []byte) []byte {
	payload, _ = sjson.SetBytes(payload, "instructions", "You are a helpful assistant. Reply briefly.")
	return payload
}

func formatUsageLimitedTestError(state proxy.CodexUsageSyncResult) (string, bool) {
	if state.UsageWindowLimitsIgnored {
		return "", false
	}
	if state.Premium5hRateLimited {
		remaining := time.Until(state.Reset5hAt).Round(time.Second)
		if remaining < 0 {
			remaining = 0
		}
		return fmt.Sprintf("上游探针返回 200，但 Codex 5h 用量头已达 %.0f%%，账号已保持限流状态，预计 %s 后恢复。", state.UsagePct5h, remaining), true
	}
	if state.HasUsage7d && state.UsagePct7d >= 100 {
		return fmt.Sprintf("上游探针返回 200，但 Codex 7d 用量头已达 %.0f%%，账号已标记为限流/用量耗尽状态。", state.UsagePct7d), true
	}
	return "", false
}

func applyUsageLimitedAccountState(store *auth.Store, account *auth.Account, state proxy.CodexUsageSyncResult) bool {
	if store == nil || account == nil {
		return false
	}
	if state.UsageWindowLimitsIgnored {
		return false
	}
	if state.Premium5hRateLimited || state.Usage7dRateLimited {
		return true
	}
	if state.HasUsage7d && state.UsagePct7d >= 100 {
		return store.MarkUsage7dRateLimited(account)
	}
	return false
}

func applyUsageLimitedTestState(store *auth.Store, account *auth.Account, state proxy.CodexUsageSyncResult) {
	applyUsageLimitedAccountState(store, account, state)
}

// sendTestEvent 发送 SSE 事件
func sendTestEvent(c *gin.Context, event testEvent) {
	observeSIWCTestEvent(c, event)
	if event.Type == "error" {
		if v, ok := c.Get(siwcTestResultKey); ok {
			event.RateLimited = v.(*siwcTestResult).Status == "rate_limited"
		}
	}
	data, err := json.Marshal(event)
	data = upstreamprivacy.Bytes(data)
	if err != nil {
		log.Printf("序列化测试事件失败: %v", err)
		return
	}
	if _, err := fmt.Fprintf(c.Writer, "data: %s\n\n", data); err != nil {
		log.Printf("写入 SSE 事件失败: %v", err)
		return
	}
	c.Writer.Flush()
}

// truncate 截断字符串
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func extractCompletedOutputText(data []byte) string {
	if text := gjson.GetBytes(data, "response.output_text").String(); text != "" {
		return text
	}
	return extractOutputItemText(gjson.GetBytes(data, "response"))
}

func extractOutputItemText(item gjson.Result) string {
	var b strings.Builder
	writeTextFromOutputItem(&b, item)
	return b.String()
}

func writeTextFromOutputItem(b *strings.Builder, item gjson.Result) {
	if !item.Exists() {
		return
	}
	switch item.Get("type").String() {
	case "output_text", "text":
		b.WriteString(item.Get("text").String())
	case "message", "assistant":
		writeTextFromContentArray(b, item.Get("content"))
	default:
		if output := item.Get("output"); output.IsArray() {
			output.ForEach(func(_, child gjson.Result) bool {
				writeTextFromOutputItem(b, child)
				return true
			})
		}
		writeTextFromContentArray(b, item.Get("content"))
	}
}

func writeTextFromContentArray(b *strings.Builder, content gjson.Result) {
	if !content.IsArray() {
		return
	}
	content.ForEach(func(_, part gjson.Result) bool {
		partType := part.Get("type").String()
		if partType == "output_text" || partType == "text" {
			b.WriteString(part.Get("text").String())
		}
		return true
	})
}

func formatUpstreamTestError(data []byte, fallback string) string {
	msg := firstNonEmptyGJSONString(data,
		"response.status_details.error.message",
		"response.error.message",
		"error.message",
		"message",
		"response.incomplete_details.reason",
		"response.status_details.message",
	)
	if msg == "" {
		msg = fallback
	}

	code := firstNonEmptyGJSONString(data,
		"response.status_details.error.code",
		"response.error.code",
		"error.code",
	)
	if code != "" && !strings.Contains(msg, code) {
		msg += " (code: " + code + ")"
	}

	return formatUpstreamEventDetail(msg, data)
}

func formatNoOutputUpstreamError(data []byte) string {
	msg := "上游已完成但没有返回文本输出"
	if status := gjson.GetBytes(data, "response.status").String(); status != "" && status != "completed" {
		msg = "上游响应状态: " + status
	}
	if reason := gjson.GetBytes(data, "response.incomplete_details.reason").String(); reason != "" {
		msg += " (" + reason + ")"
	}
	return formatUpstreamEventDetail(msg, data)
}

func formatMissingTerminalUpstreamError(lastEvent []byte) string {
	if len(lastEvent) == 0 {
		return "上游流结束但未收到任何事件"
	}
	return formatUpstreamEventDetail("上游流提前结束，未收到 response.completed 或 response.failed", lastEvent)
}

func firstNonEmptyGJSONString(data []byte, paths ...string) string {
	for _, path := range paths {
		if value := strings.TrimSpace(gjson.GetBytes(data, path).String()); value != "" {
			return value
		}
	}
	return ""
}

func formatUpstreamEventDetail(message string, data []byte) string {
	if len(data) == 0 {
		return message
	}
	detail := string(data)
	var parsed any
	if err := json.Unmarshal(data, &parsed); err == nil {
		if pretty, err := json.MarshalIndent(parsed, "", "  "); err == nil {
			detail = string(pretty)
		}
	}
	return message + "\n\n上游事件:\n" + truncate(detail, 3000)
}

func isSupportedConnectionTestModel(model string) bool {
	if strings.Contains(strings.ToLower(model), "image") {
		return false
	}
	for _, supported := range proxy.SupportedModels {
		if model == supported {
			return true
		}
	}
	return false
}

// codexAccountAdvertisesTextModel allows a connection test to use a model
// learned from the account's upstream manifest even before the global model
// registry has been synced. The account catalog is the source used by the
// model picker, so rejecting it here makes a visible model impossible to test.
func codexAccountAdvertisesTextModel(account *auth.Account, requested string) bool {
	requested = strings.TrimSpace(requested)
	if account == nil || requested == "" {
		return false
	}
	for _, model := range account.Models {
		model = strings.TrimSpace(model)
		if strings.Contains(strings.ToLower(model), "image") {
			continue
		}
		if strings.EqualFold(model, requested) {
			return true
		}
	}
	return false
}

func (h *Handler) connectionTestModel(ctx context.Context) string {
	model := strings.TrimSpace(h.store.GetTestModel())
	if proxy.IsTextTestModelID(ctx, h.db, model) {
		return model
	}
	models := proxy.TextTestModelIDs(ctx, h.db)
	if len(models) > 0 {
		return models[0]
	}
	return auth.DefaultTestModel
}

// defaultGrokConnectionTestModels：账号未声明 models 时的 Grok 连通性测试回落列表
// （与 /v1/models 的默认 Grok 模型集共用同一真相，仅文本模型）。
// 默认集按凭据类型区分（OAuth 走 CLI 通道、API Key 走公开 API），故需要账号上下文。
func defaultGrokConnectionTestModels(account *auth.Account) []string {
	return proxy.DefaultGrokModelIDsForAccount(account)
}

func (h *Handler) connectionTestModelForAccount(ctx context.Context, account *auth.Account, requested string) (string, error) {
	requested = strings.TrimSpace(requested)
	if proxy.RequestUsesSIWC(ctx, account, requested) {
		if requested != "" {
			if err := account.SIWCTestModelError(requested); err != nil {
				return "", err
			}
			return requested, nil
		}
		// SIWC is an OAuth route, so the relay-only Models accessor is empty.
		account.Mu().RLock()
		models := append([]string(nil), account.Models...)
		account.Mu().RUnlock()
		for _, model := range models {
			if account.SIWCTestModelConfigured(model) {
				return model, nil
			}
		}
		if model := h.store.GetTestModel(); account.SIWCTestModelConfigured(model) {
			return model, nil
		}
		// A configured model waiting for token refresh or a temporary child
		// cooldown is not evidence of missing authorization/model entitlement.
		for _, model := range append(models, h.store.GetTestModel()) {
			var temporary *auth.SIWCTestModelTemporaryError
			if errors.As(account.SIWCTestModelError(model), &temporary) {
				return "", temporary
			}
		}
		return "", errSIWCNoTestModels
	}
	if account != nil && account.IsClaudeOAuth() {
		models := claudeProbeModelIDs(account)
		if requested != "" {
			if strings.HasPrefix(strings.ToLower(requested), "claude-") && account.ClaudeModelWasRejected(requested) {
				return requested, nil
			}
			if h != nil && h.db != nil && account.DBID > 0 {
				row, err := h.db.GetAccountByID(ctx, account.DBID)
				if err == nil && row != nil {
					persistedModels := row.GetCredentialStringSlice("models")
					if len(persistedModels) > 0 {
						persistedMatch := false
						for _, persisted := range persistedModels {
							if strings.EqualFold(strings.TrimSpace(persisted), requested) {
								persistedMatch = true
								break
							}
						}
						if !persistedMatch {
							return "", fmt.Errorf("该 Claude 账号的持久化模型清单不支持测试模型: %s", requested)
						}
					}
				}
			}
			// 显式指定的模型不受模型级冷却(含 credits_required)阻拦:手工测试本身就是
			// 操作者在主动复探(例如刚买了 credits / 想确认套餐),上游若仍拒绝会重新标记
			// 冷却;若成功则由调用方清掉该模型的冷却。只有自动选模时才跳过冷却中的模型。
			for _, model := range models {
				if strings.EqualFold(strings.TrimSpace(model), requested) {
					return strings.TrimSpace(model), nil
				}
			}
			return "", fmt.Errorf("该 Claude 账号不支持测试模型: %s", requested)
		}
		if len(models) == 0 {
			return "", fmt.Errorf("该 Claude 账号没有可用于测试的文本模型")
		}
		// 系统设置里为 Claude 配置的默认测试模型优先；不在该账号目录或正处于
		// 模型级冷却时退回自动选模，不因配置了一个不合适的模型就让测连失败。
		if configured := h.channelTestSettingsForAccount(ctx, account).TestModel; configured != "" {
			for _, candidate := range models {
				if strings.EqualFold(strings.TrimSpace(candidate), configured) && !account.IsModelRateLimited(candidate) {
					return strings.TrimSpace(candidate), nil
				}
			}
		}
		for _, candidate := range models {
			if !account.IsModelRateLimited(candidate) && strings.Contains(strings.ToLower(candidate), "haiku") {
				return strings.TrimSpace(candidate), nil
			}
		}
		for _, candidate := range models {
			if !account.IsModelRateLimited(candidate) {
				return strings.TrimSpace(candidate), nil
			}
		}
		return "", fmt.Errorf("该 Claude 账号的文本模型均处于模型级冷却")
	}
	if account != nil && account.IsAntigravityAPI() {
		defaults := []string{h.channelTestSettingsForAccount(ctx, account).TestModel}
		if h != nil && h.store != nil {
			defaults = append(defaults, strings.TrimSpace(h.store.GetTestModel()))
		}
		return antigravityConnectionTestModel(account, requested, defaults...)
	}
	if account == nil || !account.IsRelayStyle() {
		if requested == "" {
			return h.connectionTestModel(ctx), nil
		}
		if !proxy.IsTextTestModelID(ctx, h.db, requested) && !codexAccountAdvertisesTextModel(account, requested) {
			return "", fmt.Errorf("不支持的测试模型: %s", requested)
		}
		return requested, nil
	}

	models := account.OpenAIResponsesModels()
	textModels := make([]string, 0, len(models))
	for _, model := range models {
		if isTextConnectionModel(model) {
			textModels = append(textModels, strings.TrimSpace(model))
		}
	}
	// Grok 账号常不预声明 models（依赖上游 /v1/models），回落到常见文本模型。
	if len(textModels) == 0 && account.IsGrokAPI() {
		textModels = append(textModels, defaultGrokConnectionTestModels(account)...)
	}
	if len(textModels) == 0 {
		return "", fmt.Errorf("该 Responses API 账号没有可用于测试的文本模型")
	}
	if requested != "" {
		if mappedModel, ok := proxy.ResolveAccountModelMapping(account, requested); ok && mappedModel != "" {
			for _, model := range textModels {
				if strings.EqualFold(model, mappedModel) {
					return mappedModel, nil
				}
			}
		}
		for _, model := range textModels {
			if strings.EqualFold(model, requested) {
				return model, nil
			}
		}
		return "", fmt.Errorf("该账号不支持测试模型: %s", requested)
	}

	defaultModel := strings.TrimSpace(h.store.GetTestModel())
	for _, model := range textModels {
		if strings.EqualFold(model, defaultModel) {
			return model, nil
		}
	}
	return textModels[0], nil
}

func isTextConnectionModel(model string) bool {
	model = strings.TrimSpace(strings.ToLower(model))
	return model != "" && !strings.Contains(model, "image")
}

// antigravityConnectionTestModels 是 Antigravity 账号可用于测连的文本模型：
// 把账号同步到的 wire 目录（或安全默认集）投影成对外发布的固定档位 ID，
// 与账号页下拉、/v1/models 暴露的是同一份真相。
func antigravityConnectionTestModels(account *auth.Account) []string {
	if account == nil {
		return nil
	}
	published := proxy.AntigravityPublishedModelIDs(account.AntigravityModels())
	models := make([]string, 0, len(published))
	for _, model := range published {
		if isTextConnectionModel(model) {
			models = append(models, strings.TrimSpace(model))
		}
	}
	return models
}

// antigravityConnectionTestModel 选定 Antigravity 测连模型。显式指定的模型
// 不受模型级冷却阻拦（手工测试本身就是操作者在主动复探）；自动选模时依次尝试
// 各级默认（渠道设置、全局测试模型），再偏向版本最新的 flash 低档，最后才落到
// 第一个未冷却的模型。
func antigravityConnectionTestModel(account *auth.Account, requested string, defaultModels ...string) (string, error) {
	models := antigravityConnectionTestModels(account)
	if len(models) == 0 {
		return "", fmt.Errorf("该 Antigravity 账号没有可用于测试的文本模型")
	}
	requested = strings.TrimSpace(requested)
	if requested != "" {
		for _, model := range models {
			if strings.EqualFold(model, requested) {
				return model, nil
			}
		}
		return "", fmt.Errorf("该 Antigravity 账号不支持测试模型: %s", requested)
	}
	for _, defaultModel := range defaultModels {
		defaultModel = strings.TrimSpace(defaultModel)
		if defaultModel == "" {
			continue
		}
		for _, model := range models {
			if strings.EqualFold(model, defaultModel) && !account.IsModelRateLimited(model) {
				return model, nil
			}
		}
	}
	if model := preferredAntigravityFlashLowModel(models, account.IsModelRateLimited); model != "" {
		return model, nil
	}
	for _, model := range models {
		if !account.IsModelRateLimited(model) {
			return model, nil
		}
	}
	return models[0], nil
}

// preferredAntigravityFlashLowModel 在 flash 低档里挑版本号最高的那个。账号同步到的
// 目录会长期保留已下线的旧版（如 gemini-3.5-flash 上游只回一句下线提示就断流），
// 老版本排在前面，按目录顺序取首个会把测连默认打到死模型上。
func preferredAntigravityFlashLowModel(models []string, rateLimited func(string) bool) string {
	best := ""
	bestVersion := -1.0
	for _, model := range models {
		lower := strings.ToLower(strings.TrimSpace(model))
		if !strings.Contains(lower, "flash") || !strings.HasSuffix(lower, "-low") {
			continue
		}
		if rateLimited != nil && rateLimited(model) {
			continue
		}
		version := antigravityModelVersion(lower)
		if best == "" || version > bestVersion {
			best, bestVersion = strings.TrimSpace(model), version
		}
	}
	return best
}

// antigravityModelVersion 取 gemini-<major>.<minor>-… 里的数字版本；解析不出返回 0。
func antigravityModelVersion(model string) float64 {
	rest := strings.TrimPrefix(model, "gemini-")
	if rest == model {
		return 0
	}
	end := 0
	for end < len(rest) && (rest[end] == '.' || (rest[end] >= '0' && rest[end] <= '9')) {
		end++
	}
	if end == 0 {
		return 0
	}
	version, err := strconv.ParseFloat(strings.TrimSuffix(rest[:end], "."), 64)
	if err != nil {
		return 0
	}
	return version
}

// executeAntigravityConnectionTest 用 Antigravity 专属执行器跑测连请求，
// 返回的是已归一化成 Responses SSE 的响应，后续可复用 Codex 路径的流解析。
// 与调度路径一致：OAuth 号收到 401 先用 RT 换一次 AT 再重试一次，避免仅因
// AT 过期就把号标成未授权；allowRefresh=false（回收站临时账号）不回写凭据。
func (h *Handler) executeAntigravityConnectionTest(ctx context.Context, account *auth.Account, model string, payload []byte, proxyURL string, allowRefresh bool) (*http.Response, error) {
	execute := h.antigravityProbeExecutor()
	resp, err := execute(ctx, account, model, payload, true, proxyURL)
	if err != nil || resp == nil {
		return resp, err
	}
	if resp.StatusCode != http.StatusUnauthorized || !allowRefresh || h == nil || h.store == nil ||
		account.AntigravityAuthKind() != auth.AntigravityAuthKindOAuth {
		return resp, nil
	}
	if refreshErr := h.store.RefreshAntigravityAccount(ctx, account); refreshErr != nil {
		// 刷新也失败：把原始 401 交给调用方按未授权处理。
		return resp, nil
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	return execute(ctx, account, model, payload, true, proxyURL)
}

type batchTestRequest struct {
	TestMode string                    `json:"test_mode"`
	IDs      *[]int64                  `json:"ids"`
	Selector *accountOperationSelector `json:"selector,omitempty"`
	// RestoreOnSuccess 仅回收站批量测试使用：测试通过的账号自动恢复到账号池。
	RestoreOnSuccess bool `json:"restore_on_success"`
}

// persistRecycleBinTestResult 将回收站测试结果写入账号 credentials，供列表展示。
func (h *Handler) persistRecycleBinTestResult(id int64, status string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.db.UpdateCredentials(ctx, id, map[string]interface{}{
		"recycle_last_test_status": status,
		"recycle_last_test_at":     time.Now().Format(time.RFC3339),
	}); err != nil {
		log.Printf("写入回收站测试结果失败 (account %d): %v", id, err)
	}
}

type batchOperationEvent struct {
	Type               string `json:"type"` // start | progress | complete
	Action             string `json:"action"`
	Status             string `json:"status,omitempty"`
	HTTPStatus         int    `json:"http_status,omitempty"`
	Current            int    `json:"current"`
	Total              int    `json:"total"`
	Success            int64  `json:"success"`
	Failed             int64  `json:"failed"`
	Banned             int64  `json:"banned,omitempty"`
	SIWCUnavailable    int64  `json:"siwc_unavailable,omitempty"`
	RateLimited        int64  `json:"rate_limited,omitempty"`
	Deleted            int64  `json:"deleted,omitempty"`
	AccountID          int64  `json:"account_id,omitempty"`
	AccountName        string `json:"account_name,omitempty"`
	AccountEmail       string `json:"account_email,omitempty"`
	Message            string `json:"message,omitempty"`
	Error              string `json:"error,omitempty"`
	Output             string `json:"output,omitempty"`
	OutputTruncated    bool   `json:"output_truncated,omitempty"`
	TestModel          string `json:"test_model,omitempty"`
	TestMode           string `json:"test_mode,omitempty"`
	TestTransport      string `json:"test_transport,omitempty"`
	ResponseModel      string `json:"response_model,omitempty"`
	ResponseFieldCount *int   `json:"response_field_count,omitempty"`
}

func runtimeAccountOperationIdentity(account *auth.Account) (string, string) {
	if account == nil {
		return "", ""
	}
	account.Mu().RLock()
	email := strings.TrimSpace(account.Email)
	account.Mu().RUnlock()
	return "", email
}

func batchOperationHTTPStatus(status, message string) int {
	if status == "success" {
		return http.StatusOK
	}

	normalized := strings.ToLower(message)
	for _, marker := range []string{
		"上游返回 ",
		"http ",
		"status code ",
		"status ",
		"status=",
		"status:",
		"状态码 ",
	} {
		index := strings.Index(normalized, marker)
		if index < 0 {
			continue
		}
		remainder := strings.TrimLeft(normalized[index+len(marker):], " :=-")
		if len(remainder) < 3 {
			continue
		}
		code, err := strconv.Atoi(remainder[:3])
		if err == nil && code >= 100 && code <= 599 {
			return code
		}
	}
	return 0
}

type batchTestCounts struct {
	Total           int
	Success         int64
	Failed          int64
	Banned          int64
	SIWCUnavailable int64
	RateLimited     int64
}

func resolveBatchTestAccounts(store *auth.Store, ids *[]int64) ([]*auth.Account, int) {
	if store == nil {
		return nil, 0
	}
	if ids == nil {
		return store.Accounts(), 0
	}

	accounts := make([]*auth.Account, 0, len(*ids))
	missing := 0
	seen := make(map[int64]struct{}, len(*ids))
	for _, id := range *ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		acc := store.FindByID(id)
		if acc == nil {
			missing++
			continue
		}
		accounts = append(accounts, acc)
	}
	return accounts, missing
}

// BatchTest 批量测试账号连接；未传 ids 时测试所有账号，传 ids 时仅测试指定账号。
// POST /api/admin/accounts/batch-test
func (h *Handler) BatchTest(c *gin.Context) {
	c.Writer = testResponseWriter{c.Writer}
	var req batchTestRequest
	if c.Request.Body != nil && c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			writeError(c, http.StatusBadRequest, "请求格式错误")
			return
		}
	}
	testContext, modeErr := proxy.WithCodexTestMode(c.Request.Context(), req.TestMode)
	if modeErr != nil {
		writeError(c, http.StatusBadRequest, modeErr.Error())
		return
	}
	c.Request = c.Request.WithContext(testContext)
	if req.IDs != nil && req.Selector != nil {
		writeError(c, http.StatusBadRequest, "ids 与 selector 不能同时提供")
		return
	}
	if req.Selector != nil {
		selectorCtx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
		ids, err := h.resolveAccountOperationSelector(selectorCtx, req.Selector)
		cancel()
		if err != nil {
			writeError(c, http.StatusBadRequest, err.Error())
			return
		}
		req.IDs = &ids
	}
	if req.IDs != nil && len(*req.IDs) == 0 {
		writeError(c, http.StatusBadRequest, "请提供要测试的账号 ID 列表")
		return
	}

	accounts, missingCount := resolveBatchTestAccounts(h.store, req.IDs)
	h.serveBatchTest(c, accounts, missingCount, h.runSingleBatchTest)
}

// RecycleBinBatchTest 批量测试回收站账号连接；未传 ids 时测试回收站全部账号。
// 账号以临时对象构建，不参与调度，测试结果不回写任何账号状态。
// POST /api/admin/accounts/recycle-bin/batch-test
func (h *Handler) RecycleBinBatchTest(c *gin.Context) {
	c.Writer = testResponseWriter{c.Writer}
	var req batchTestRequest
	if c.Request.Body != nil && c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			writeError(c, http.StatusBadRequest, "请求格式错误")
			return
		}
	}
	testContext, modeErr := proxy.WithCodexTestMode(c.Request.Context(), req.TestMode)
	if modeErr != nil {
		writeError(c, http.StatusBadRequest, modeErr.Error())
		return
	}
	c.Request = c.Request.WithContext(testContext)

	if req.IDs != nil && len(*req.IDs) == 0 {
		writeError(c, http.StatusBadRequest, "请提供要测试的账号 ID 列表")
		return
	}
	if req.Selector != nil {
		writeError(c, http.StatusBadRequest, "回收站批量测试不支持 selector")
		return
	}

	listCtx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	rows, err := h.db.ListDeleted(listCtx)
	cancel()
	if err != nil {
		writeInternalError(c, err)
		return
	}
	binIDs := make(map[int64]struct{}, len(rows))
	for _, row := range rows {
		binIDs[row.ID] = struct{}{}
	}

	wanted := make([]int64, 0, len(rows))
	missing := 0
	if req.IDs == nil {
		for _, row := range rows {
			wanted = append(wanted, row.ID)
		}
	} else {
		seen := make(map[int64]struct{}, len(*req.IDs))
		for _, id := range *req.IDs {
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			if _, ok := binIDs[id]; ok {
				wanted = append(wanted, id)
			} else {
				missing++
			}
		}
	}

	accounts := make([]*auth.Account, 0, len(wanted))
	for _, id := range wanted {
		buildCtx, buildCancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
		acc, buildErr := h.store.BuildTransientAccountByID(buildCtx, id)
		buildCancel()
		if buildErr != nil || acc == nil {
			missing++
			continue
		}
		accounts = append(accounts, acc)
	}

	restoreOnSuccess := req.RestoreOnSuccess
	testFn := func(ctx context.Context, acc *auth.Account) (string, string) {
		status, msg := h.runRecycleBinSingleTest(ctx, acc)
		h.persistRecycleBinTestResult(acc.DBID, status)
		if status == "success" && restoreOnSuccess {
			restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 5*time.Second)
			restoreErr := h.restoreAccountByID(restoreCtx, acc.DBID)
			restoreCancel()
			if restoreErr != nil {
				msg = "测试通过，但自动恢复失败: " + restoreErr.Error()
			} else {
				msg = "测试通过，已自动恢复"
			}
		}
		return status, msg
	}
	h.serveBatchTest(c, accounts, missing, testFn)
}

// serveBatchTest 统一处理批量测试的流式/非流式响应；testFn 决定单账号测试行为。
func (h *Handler) serveBatchTest(c *gin.Context, accounts []*auth.Account, missingCount int, testFn func(context.Context, *auth.Account) (string, string)) {
	if strings.EqualFold(c.Query("stream"), "true") {
		h.streamBatchTest(c, accounts, missingCount, testFn)
		return
	}

	if len(accounts) == 0 && missingCount == 0 {
		c.JSON(http.StatusOK, gin.H{"total": 0, "success": 0, "failed": 0, "banned": 0, "siwc_unavailable": 0, "rate_limited": 0})
		return
	}

	counts := h.runBatchTest(c.Request.Context(), accounts, missingCount, testFn, nil)
	c.JSON(http.StatusOK, gin.H{
		"total":            counts.Total,
		"success":          counts.Success,
		"failed":           counts.Failed,
		"banned":           counts.Banned,
		"siwc_unavailable": counts.SIWCUnavailable,
		"rate_limited":     counts.RateLimited,
	})
}

func (h *Handler) streamBatchTest(c *gin.Context, accounts []*auth.Account, missingCount int, testFn func(context.Context, *auth.Account) (string, string)) {
	total := len(accounts) + missingCount
	setupSSE(c)
	sendSSEJSON(c, batchOperationEvent{Type: "start", Action: "batch_test", Total: total})
	if total == 0 {
		sendSSEJSON(c, batchOperationEvent{Type: "complete", Action: "batch_test"})
		return
	}

	events := make(chan batchOperationEvent, min(len(accounts)+2, 64))
	ctx := c.Request.Context()
	go func() {
		counts := h.runBatchTest(ctx, accounts, missingCount, testFn, func(event batchOperationEvent) {
			select {
			case events <- event:
			case <-ctx.Done():
			}
		})
		select {
		case events <- batchOperationEvent{
			Type:            "complete",
			Action:          "batch_test",
			Current:         counts.Total,
			Total:           counts.Total,
			Success:         counts.Success,
			Failed:          counts.Failed,
			Banned:          counts.Banned,
			SIWCUnavailable: counts.SIWCUnavailable,
			RateLimited:     counts.RateLimited,
		}:
		case <-ctx.Done():
		}
		close(events)
	}()

	for event := range events {
		sendSSEJSON(c, event)
	}
}

func (h *Handler) runBatchTest(ctx context.Context, accounts []*auth.Account, missingCount int, testFn func(context.Context, *auth.Account) (string, string), onProgress func(batchOperationEvent)) batchTestCounts {
	total := len(accounts) + missingCount
	concurrency := h.batchTestConcurrency(ctx, accounts)

	var (
		successCount         int64
		failedCount          = int64(missingCount)
		bannedCount          int64
		siwcUnavailableCount int64
		rateLimitCount       int64
		completedCount       = int64(missingCount)
		wg                   sync.WaitGroup
		sem                  = make(chan struct{}, concurrency)
	)

	if missingCount > 0 && onProgress != nil {
		onProgress(batchOperationEvent{
			Type:    "progress",
			Action:  "batch_test",
			Current: missingCount,
			Total:   total,
			Failed:  failedCount,
			Error:   fmt.Sprintf("%d 个账号不在运行时池中", missingCount),
		})
	}

	for _, account := range accounts {
		wg.Add(1)
		go func(acc *auth.Account) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				atomic.AddInt64(&failedCount, 1)
				h.emitBatchTestProgress(onProgress, acc.DBID, total, &completedCount, &successCount, &failedCount, &bannedCount, &siwcUnavailableCount, &rateLimitCount, "failed", "测试已取消", nil)
				return
			}
			defer func() { <-sem }()

			testCtx := ctx
			var output *batchTestOutput
			if onProgress != nil {
				output = &batchTestOutput{}
				testCtx = context.WithValue(ctx, batchTestOutputContextKey{}, output)
			}
			status, message := testFn(testCtx, acc)
			switch status {
			case "success":
				atomic.AddInt64(&successCount, 1)
			case "banned":
				atomic.AddInt64(&bannedCount, 1)
			case "siwc_unavailable":
				atomic.AddInt64(&siwcUnavailableCount, 1)
			case "rate_limited":
				atomic.AddInt64(&rateLimitCount, 1)
			default:
				atomic.AddInt64(&failedCount, 1)
			}
			h.emitBatchTestProgress(onProgress, acc.DBID, total, &completedCount, &successCount, &failedCount, &bannedCount, &siwcUnavailableCount, &rateLimitCount, status, message, output)
		}(account)
	}

	wg.Wait()
	return batchTestCounts{
		Total:           total,
		Success:         atomic.LoadInt64(&successCount),
		Failed:          atomic.LoadInt64(&failedCount),
		Banned:          atomic.LoadInt64(&bannedCount),
		SIWCUnavailable: atomic.LoadInt64(&siwcUnavailableCount),
		RateLimited:     atomic.LoadInt64(&rateLimitCount),
	}
}

func (h *Handler) emitBatchTestProgress(
	onProgress func(batchOperationEvent),
	accountID int64,
	total int,
	completedCount *int64,
	successCount *int64,
	failedCount *int64,
	bannedCount *int64,
	siwcUnavailableCount *int64,
	rateLimitCount *int64,
	status string,
	message string,
	output *batchTestOutput,
) {
	if onProgress == nil {
		return
	}
	accountName, accountEmail := h.accountOperationIdentity(accountID)
	current := int(atomic.AddInt64(completedCount, 1))
	event := batchOperationEvent{
		Type:            "progress",
		Action:          "batch_test",
		Status:          status,
		HTTPStatus:      batchOperationHTTPStatus(status, message),
		Current:         current,
		Total:           total,
		Success:         atomic.LoadInt64(successCount),
		Failed:          atomic.LoadInt64(failedCount),
		Banned:          atomic.LoadInt64(bannedCount),
		SIWCUnavailable: atomic.LoadInt64(siwcUnavailableCount),
		RateLimited:     atomic.LoadInt64(rateLimitCount),
		AccountID:       accountID,
		AccountName:     accountName,
		AccountEmail:    accountEmail,
		Message:         message,
	}
	if status == "failed" {
		event.Error = message
	}
	if output != nil {
		event.Output = string(output.text)
		event.OutputTruncated = output.truncated
		event.TestModel = output.model
		event.TestMode = output.mode
		event.TestTransport = output.transport
		if output.httpStatus > 0 {
			event.HTTPStatus = output.httpStatus
		}
		event.ResponseModel = output.responseModel
		event.ResponseFieldCount = output.responseFieldCount
		if event.TestMode == "bps" {
			event.TestMode = "responses"
		}
	}
	onProgress(event)
}

func (h *Handler) runSingleBatchTest(ctx context.Context, acc *auth.Account) (resultStatus string, resultMessage string) {
	if err := proxy.ValidateCodexTestMode(ctx, acc); err != nil {
		return "failed", err.Error()
	}
	testCtx, cancel := context.WithTimeout(ctx, batchTestAccountTimeout)
	defer cancel()
	if acc == nil {
		return "failed", "账号不存在"
	}

	if !acc.IsRelayStyle() && !acc.IsCodexAgentIdentity() && !proxy.RequestUsesSIWC(ctx, acc, "") && acc.GetAccessToken() == "" {
		acc.Mu().RLock()
		hasRefreshToken := acc.RefreshToken != ""
		acc.Mu().RUnlock()
		if !hasRefreshToken && testTargetsActiveRoute(acc, false) {
			h.store.MarkError(acc, "批量测试失败: 账号缺少 access_token 和 refresh_token")
		}
		return "failed", "账号缺少 access_token 和 refresh_token"
	}

	if status, msg, done := h.batchTestSkipDeactivatedWorkspace(acc); done {
		return status, msg
	}

	var siwcResult *siwcTestResult
	if proxy.RequestUsesSIWC(testCtx, acc, "") {
		siwcResult = &siwcTestResult{}
		testCtx = context.WithValue(testCtx, siwcTestContextKey{}, siwcResult)
		if output := batchTestOutputFromContext(testCtx); output != nil {
			output.mode = proxy.CodexTestModeLabel(testCtx, acc, "")
		}
		defer func() {
			if siwcResult.AuthorizationFailure {
				resultStatus = siwcResult.authorizationFailureStatus()
			} else if siwcResult.Status == "rate_limited" {
				resultStatus = "rate_limited"
			}
			siwcResult.Status = resultStatus
			if resultStatus != "success" {
				resultMessage = sanitizeCodexTestText(resultMessage, codexTestSecrets(acc))
				siwcResult.Error = resultMessage
			}
			h.recordSIWCTest(acc, siwcResult)
		}()
	}
	testModel, modelErr := h.connectionTestModelForAccount(testCtx, acc, "")
	if modelErr != nil {
		if siwcResult != nil {
			siwcResult.AuthorizationFailure = siwcTestModelAuthorizationFailure(modelErr)
		}
		if msg, ok := batchTestContextFailure(testCtx, modelErr); ok {
			return "failed", msg
		}
		return "failed", modelErr.Error()
	}
	if status, msg, done := h.batchTestWhamPreflight(testCtx, acc, testModel); done {
		return status, msg
	}
	if output := batchTestOutputFromContext(testCtx); output != nil {
		output.model = testModel
		output.mode = proxy.CodexTestModeLabel(testCtx, acc, testModel)
	}
	if siwcResult != nil {
		siwcResult.Model, siwcResult.Transport = testModel, "http"
	}
	securityCfg := h.store.ClaudeSecurityConfig()
	payload, payloadErr := h.buildAccountConnectionTestPayload(testCtx, acc, testModel, securityCfg)
	if payloadErr != nil {
		return "failed", payloadErr.Error()
	}
	start := time.Now()

	var resp *http.Response
	var err error
	var swBefore auth.SIWCUsageResetCheckpoint
	if proxy.RequestUsesSIWC(testCtx, acc, testModel) {
		swBefore = acc.CaptureSIWCUsageReset()
		resp, err = h.executeSIWCConnectionTest(testCtx, acc, payload, h.store.ResolveProxyForAccount(acc))
		observeSIWCTestError(testCtx, err)
	} else if acc.IsClaudeOAuth() {
		resp, err = proxy.ExecuteClaudeMessagesRequest(testCtx, acc, payload, h.store.ResolveProxyForAccount(acc), nil, acc.EffectiveClaudeFingerprintMode(h.store.ClaudeFingerprintModeDefault()), securityCfg)
	} else if acc.IsAntigravityAPI() {
		resp, err = h.executeAntigravityConnectionTest(testCtx, acc, testModel, payload, h.store.ResolveProxyForAccount(acc), true)
	} else if acc.IsRelayStyle() {
		resp, err = proxy.ExecuteRelayStyleRequest(testCtx, acc, payload, h.store.ResolveProxyForAccount(acc), nil)
	} else {
		resp, err = proxy.ExecuteRequest(h.codexAccountTestContext(testCtx, acc), acc, payload, proxy.ResolveExplicitSessionID(nil, payload), h.store.ResolveProxyForAccount(acc), "", nil, nil)
	}
	if err != nil {
		if msg, ok := batchTestContextFailure(testCtx, err); ok {
			if errors.Is(testCtx.Err(), context.DeadlineExceeded) && testTargetsActiveRoute(acc, siwcResult != nil) {
				h.store.ReportRequestFailure(acc, "timeout", batchTestAccountTimeout)
			}
			return "failed", msg
		}
		return "failed", err.Error()
	}
	defer resp.Body.Close()
	updateAccountHealth := testTargetsActiveRoute(acc, siwcResult != nil)
	defer scopeSIWCTestRejection(siwcResult, resp)

	if siwcResult != nil {
		if info := proxy.SIWCResponseDiagnostic(resp); info != nil {
			siwcResult.Transport, siwcResult.HTTPStatus = info.Transport, info.HTTPStatus
		}
		if output := batchTestOutputFromContext(testCtx); output != nil {
			output.transport, output.httpStatus = siwcResult.Transport, resp.StatusCode
		}
	}
	switch resp.StatusCode {
	case http.StatusOK:
		if acc.IsClaudeOAuth() {
			proxy.SyncClaudeUsageState(h.store, acc, resp)
			status, msg := readClaudeMessagesStream(testCtx, resp, batchTestOutputFromContext(testCtx).append)
			if status != "success" {
				applyClaudeConnectionStreamFailure(h, acc, testModel, status, msg, resp)
			}
			if status == "rate_limited" {
				return "rate_limited", msg
			}
			if status != "success" {
				return "failed", msg
			}
			proxy.NoteClaudeGatedModelSuccess(h.store, acc, testModel)
		} else if updateAccountHealth && siwcResult == nil && !acc.IsRelayStyle() {
			usageState := proxy.SyncCodexUsageState(h.store, acc, resp)
			applyUsageLimitedTestState(h.store, acc, usageState)
			if msg, limited := formatUsageLimitedTestError(usageState); limited {
				return "rate_limited", msg
			}
		}
		status, msg := "success", "测试通过"
		if !acc.IsClaudeOAuth() {
			status, msg = h.readBatchTestStreamResult(testCtx, acc, resp, testModel)
		}
		if status != "success" {
			return status, msg
		}
		if acc.IsClaudeOAuth() && claudeConnectionTestShouldPreserveUsageCooldown(acc, resp) {
			return "rate_limited", "Claude 上游返回了有效响应，但账号仍处于配额/限流状态"
		}
		// 测试成功即重置失败/冷却状态，用量限制由调度器自行判断
		if updateAccountHealth && (resp.Request == nil || !auth.SIWCAgentCredentialRejected(resp.Request.Context())) {
			if siwcResult != nil {
				h.store.RecordSIWCManualTestSuccess(acc, swBefore, false)
			} else {
				h.store.RecordManualTestSuccess(acc, time.Since(start))
			}
		}
		return "success", msg
	case http.StatusUnauthorized:
		body, readErr := readBatchTestErrorBody(testCtx, resp.Body)
		if readErr != nil {
			return h.handleBatchTestReadError(testCtx, acc, readErr)
		}
		if acc.IsClaudeOAuth() {
			proxy.SyncClaudeUsageState(h.store, acc, resp)
		} else if updateAccountHealth && siwcResult == nil && !acc.IsRelayStyle() {
			proxy.SyncCodexUsageState(h.store, acc, resp)
		}
		if updateAccountHealth && (resp.Request == nil || !auth.SIWCAgentCredentialRejected(resp.Request.Context())) {
			h.store.MarkCooldownWithError(acc, 24*time.Hour, "unauthorized", fmt.Sprintf("上游返回 %d: %s", resp.StatusCode, truncate(string(body), 300)))
		}
		if siwcResult != nil {
			siwcResult.AuthorizationFailure = true
			return "banned", formatSIWCTestHTTPError(acc, resp.StatusCode, body, "账号授权失败")
		}
		return "banned", "上游返回 401: 账号授权失败"
	case http.StatusTooManyRequests:
		body, readErr := readBatchTestErrorBody(testCtx, resp.Body)
		if readErr != nil {
			return h.handleBatchTestReadError(testCtx, acc, readErr)
		}
		if siwcResult != nil {
			if updateAccountHealth {
				proxy.Apply429Cooldown(h.store, acc, body, resp, testModel)
			}
			if proxy.IsSIWCUsageLimit429(resp, body) {
				return "rate_limited", formatSIWCTestHTTPError(acc, resp.StatusCode, body, "账号触发限流")
			}
			return "failed", formatSIWCTestHTTPError(acc, resp.StatusCode, body, "测试失败")
		}
		if !updateAccountHealth {
			return "rate_limited", formatSIWCTestHTTPError(acc, resp.StatusCode, body, "触发限流")
		}
		// Grok 走 relay 但有 free-usage-exhausted 语义，须交给 Apply429Cooldown 识别耗尽
		// （→ 24h usage_limited + 落权威用量快照），不能并入 relay 的 1 分钟 rate_limited。
		if acc.IsClaudeOAuth() {
			if proxy.HandleClaudeModelBillingRejection(h.store, acc, testModel, resp.StatusCode, body) {
				return "rate_limited", fmt.Sprintf("上游模型 %s 需要 usage credits，当前账号套餐不可用", testModel)
			}
			proxy.SyncClaudeUsageState(h.store, acc, resp)
		} else if acc.IsAntigravityAPI() {
			proxy.ApplyAntigravityCooldown(h.store, acc, resp.StatusCode, body, resp, testModel)
		} else if acc.IsRelayStyle() && !acc.IsGrokAPI() {
			h.store.MarkCooldown(acc, time.Minute, "rate_limited")
		} else {
			if !acc.IsRelayStyle() {
				proxy.SyncCodexUsageState(h.store, acc, resp)
			}
			proxy.Apply429Cooldown(h.store, acc, body, resp, testModel)
		}
		return "rate_limited", "上游返回 429: 账号触发限流"
	default:
		body, readErr := readBatchTestErrorBody(testCtx, resp.Body)
		if readErr != nil {
			return h.handleBatchTestReadError(testCtx, acc, readErr)
		}
		msg := fmt.Sprintf("上游返回 %d: %s", resp.StatusCode, truncate(string(body), 300))
		if siwcResult != nil {
			msg = formatSIWCTestHTTPError(acc, resp.StatusCode, body, "测试失败")
			if siwcTestAuthorizationRejected(resp.StatusCode, body) {
				siwcResult.markAuthorizationFailure(siwcTestFailureKind(resp.StatusCode, body))
				return siwcResult.authorizationFailureStatus(), msg
			}
		}
		if updateAccountHealth && resp.StatusCode == http.StatusForbidden && proxy.IsAgentRuntimeDeletedError(body) {
			h.store.MarkCooldownWithErrorExactDuration(acc, 24*time.Hour, "unauthorized", msg)
			return "banned", msg
		}
		// Cloud Code 503 是共享容量耗尽，号本身有效：记模型级冷却并按限流归类。
		if acc.IsAntigravityAPI() && resp.StatusCode == http.StatusServiceUnavailable &&
			proxy.ApplyAntigravityCooldown(h.store, acc, resp.StatusCode, body, resp, testModel) {
			return "rate_limited", msg
		}
		if updateAccountHealth && shouldMarkBatchTestAccountError(resp.StatusCode, body) {
			if proxy.IsDeactivatedWorkspaceError(body) {
				h.store.MarkDeactivatedWorkspace(acc, "批量测试"+msg)
			} else {
				h.store.MarkError(acc, "批量测试"+msg)
			}
		}
		return "failed", msg
	}
}

// runRecycleBinSingleTest 测试单个回收站账号的连通性。账号是临时对象，
// 全程不调用任何会回写账号/调度状态的方法（MarkError/MarkCooldown/
// RecordManualTestSuccess 等），测试结果仅用于展示。
func (h *Handler) runRecycleBinSingleTest(ctx context.Context, acc *auth.Account) (string, string) {
	if acc != nil && acc.IsSIWC() {
		// A SIWC probe may rotate its shared RT. Recycle-bin checks are read-only.
		return "failed", "请先恢复 SIWC 账号，再测试连接"
	}
	if err := proxy.ValidateCodexTestMode(ctx, acc); err != nil {
		return "failed", err.Error()
	}
	testCtx, cancel := context.WithTimeout(ctx, batchTestAccountTimeout)
	defer cancel()
	if acc == nil {
		return "failed", "账号不存在"
	}

	if !acc.IsRelayStyle() && !acc.IsCodexAgentIdentity() && acc.GetAccessToken() == "" {
		return "failed", "账号缺少可用的 Access Token"
	}

	testModel, modelErr := h.connectionTestModelForAccount(testCtx, acc, "")
	if modelErr != nil {
		if msg, ok := batchTestContextFailure(testCtx, modelErr); ok {
			return "failed", msg
		}
		return "failed", modelErr.Error()
	}
	if output := batchTestOutputFromContext(testCtx); output != nil {
		output.model = testModel
		output.mode = proxy.CodexTestModeLabel(testCtx, acc, testModel)
	}
	claudeSecurityCfg := h.store.ClaudeSecurityConfig()
	payload, payloadErr := h.buildAccountConnectionTestPayload(testCtx, acc, testModel, claudeSecurityCfg)
	if payloadErr != nil {
		return "failed", payloadErr.Error()
	}

	var resp *http.Response
	var err error
	if acc.IsClaudeOAuth() {
		resp, err = proxy.ExecuteClaudeMessagesRequest(testCtx, acc, payload, h.store.ResolveProxyForAccount(acc), nil, acc.EffectiveClaudeFingerprintMode(h.store.ClaudeFingerprintModeDefault()), claudeSecurityCfg)
	} else if acc.IsAntigravityAPI() {
		// 回收站账号是临时对象：401 不做凭据刷新，只展示结果。
		resp, err = h.executeAntigravityConnectionTest(testCtx, acc, testModel, payload, h.store.ResolveProxyForAccount(acc), false)
	} else if acc.IsRelayStyle() {
		resp, err = proxy.ExecuteRelayStyleRequest(testCtx, acc, payload, h.store.ResolveProxyForAccount(acc), nil)
	} else {
		resp, err = proxy.ExecuteRequest(h.codexAccountTestContext(testCtx, acc), acc, payload, proxy.ResolveExplicitSessionID(nil, payload), h.store.ResolveProxyForAccount(acc), "", nil, nil)
	}
	if err != nil {
		if msg, ok := batchTestContextFailure(testCtx, err); ok {
			return "failed", msg
		}
		return "failed", err.Error()
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		if acc.IsClaudeOAuth() {
			// Recycle-bin tests are intentionally read-only. Inspect the native
			// response headers without mutating the transient account snapshot.
			status, msg := readClaudeMessagesStream(testCtx, resp, batchTestOutputFromContext(testCtx).append)
			if status == "success" && claudeConnectionTestShouldPreserveUsageCooldown(acc, resp) {
				return "rate_limited", "Claude 上游返回了有效响应，但账号仍处于配额/限流状态"
			}
			return status, msg
		} else if !acc.IsRelayStyle() {
			// store 传 nil：只解析用量头用于结果展示，不持久化、不改限流状态。
			usageState := proxy.SyncCodexUsageState(nil, acc, resp)
			if msg, limited := formatUsageLimitedTestError(usageState); limited {
				return "rate_limited", msg
			}
		}
		return readRecycleBinTestStream(testCtx, resp)
	case http.StatusUnauthorized:
		body, _ := readBatchTestErrorBody(testCtx, resp.Body)
		return "banned", fmt.Sprintf("上游返回 401: %s", truncate(string(body), 300))
	case http.StatusTooManyRequests:
		body, _ := readBatchTestErrorBody(testCtx, resp.Body)
		return "rate_limited", fmt.Sprintf("上游返回 429: %s", truncate(string(body), 300))
	default:
		body, readErr := readBatchTestErrorBody(testCtx, resp.Body)
		if readErr != nil {
			if msg, ok := batchTestContextFailure(testCtx, readErr); ok {
				return "failed", msg
			}
			return "failed", readErr.Error()
		}
		return "failed", fmt.Sprintf("上游返回 %d: %s", resp.StatusCode, truncate(string(body), 300))
	}
}

// readRecycleBinTestStream 读取测试 SSE 流并判定结果；与
// readBatchTestStreamResult 等价，但不回写任何账号状态。
func readRecycleBinTestStream(ctx context.Context, resp *http.Response) (string, string) {
	output := batchTestOutputFromContext(ctx)
	hasContent := false
	gotTerminal := false
	resultStatus := ""
	resultMessage := ""
	var lastUpstreamEvent []byte

	readErr := proxy.ReadSSEStream(resp.Body, func(data []byte) bool {
		lastUpstreamEvent = append(lastUpstreamEvent[:0], data...)
		output.observeResponses(data)
		switch gjson.GetBytes(data, "type").String() {
		case "response.output_text.delta":
			if gjson.GetBytes(data, "delta").String() != "" {
				hasContent = true
			}
		case "response.output_text.done":
			if !hasContent && gjson.GetBytes(data, "text").String() != "" {
				hasContent = true
			}
		case "response.content_part.done":
			if !hasContent && gjson.GetBytes(data, "part.text").String() != "" {
				hasContent = true
			}
		case "response.output_item.done":
			if !hasContent && extractOutputItemText(gjson.GetBytes(data, "item")) != "" {
				hasContent = true
			}
		case "response.completed":
			gotTerminal = true
			if status := gjson.GetBytes(data, "response.status").String(); status == "failed" || status == "incomplete" {
				resultStatus = "failed"
				if proxy.IsUsageLimitReachedError(data) {
					resultStatus = "rate_limited"
				}
				resultMessage = formatUpstreamTestError(data, "上游返回 "+status)
				return false
			}
			if !hasContent && extractCompletedOutputText(data) != "" {
				hasContent = true
			}
			if !hasContent {
				resultStatus = "failed"
				resultMessage = formatNoOutputUpstreamError(data)
				return false
			}
			resultStatus = "success"
			resultMessage = "测试通过"
			return false
		case "response.failed":
			gotTerminal = true
			resultStatus = "failed"
			if proxy.IsUsageLimitReachedError(data) {
				resultStatus = "rate_limited"
			}
			resultMessage = formatUpstreamTestError(data, "上游返回 response.failed")
			return false
		case "error":
			gotTerminal = true
			resultStatus = "failed"
			resultMessage = formatUpstreamTestError(data, "上游返回 error 事件")
			return false
		}
		return true
	})

	if readErr != nil {
		if msg, ok := batchTestContextFailure(ctx, readErr); ok {
			return "failed", msg
		}
		return "failed", readErr.Error()
	}
	if resultStatus != "" {
		return resultStatus, resultMessage
	}
	if !gotTerminal {
		return "failed", formatMissingTerminalUpstreamError(lastUpstreamEvent)
	}
	return "failed", "上游测试未返回明确结果"
}

func (h *Handler) batchTestSkipDeactivatedWorkspace(acc *auth.Account) (string, string, bool) {
	if h == nil || h.store == nil || acc == nil {
		return "", "", false
	}
	msg, ok := h.store.LinkedDeactivatedWorkspaceResult(acc)
	if !ok {
		return "", "", false
	}
	if acc.RuntimeStatus() != "error" {
		h.store.MarkError(acc, msg)
	}
	return "failed", msg, true
}

func (h *Handler) batchTestWhamPreflight(ctx context.Context, acc *auth.Account, models ...string) (string, string, bool) {
	// SIWC's public API grant does not imply permission to query Codex WHAM.
	// A quota-endpoint 401 must not quarantine the account before its test.
	mode := proxy.CodexTestModeLabel(ctx, acc, models...)
	if mode == "bps" || mode == "siwc" || acc.IsSIWC() {
		return "", "", false
	}
	if h == nil || h.store == nil || acc == nil || acc.IsRelayStyle() || acc.GetAccessToken() == "" {
		return "", "", false
	}

	whamCtx, cancel := context.WithTimeout(ctx, batchTestWhamTimeout)
	defer cancel()

	usage, resp, err := proxy.QueryWhamUsage(whamCtx, acc, h.store.ResolveProxyForAccount(acc))
	if resp != nil && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			msg := fmt.Sprintf("WHAM 用量探针返回 %d: %s", resp.StatusCode, truncate(string(body), 300))
			h.store.MarkCooldownWithError(acc, 24*time.Hour, "unauthorized", msg)
			return "banned", msg, true
		default:
			if shouldMarkUsageProbeAccountError(resp.StatusCode, body) {
				msg := fmt.Sprintf("WHAM 用量探针返回 %d: %s", resp.StatusCode, truncate(string(body), 300))
				if proxy.IsDeactivatedWorkspaceError(body) {
					h.store.MarkDeactivatedWorkspace(acc, msg)
				} else {
					h.store.MarkError(acc, msg)
				}
				return "failed", msg, true
			}
		}
	}
	if err != nil || usage == nil {
		return "", "", false
	}

	usageState := proxy.ApplyWhamUsage(h.store, acc, usage)
	applyUsageLimitedTestState(h.store, acc, usageState)
	if msg, limited := formatUsageLimitedTestError(usageState); limited {
		return "rate_limited", msg, true
	}
	return "", "", false
}

func (h *Handler) readBatchTestStreamResult(ctx context.Context, acc *auth.Account, resp *http.Response, model string) (string, string) {
	output := batchTestOutputFromContext(ctx)
	hasContent := false
	gotTerminal := false
	resultStatus := ""
	resultMessage := ""
	var lastUpstreamEvent []byte
	terminalFailure := func(payload []byte, fallback string) (string, string) {
		if result, _ := ctx.Value(siwcTestContextKey{}).(*siwcTestResult); result != nil && siwcTestAuthorizationRejected(0, payload) {
			result.markAuthorizationFailure(siwcTestFailureKind(0, payload))
			return result.authorizationFailureStatus(), formatUpstreamTestError(payload, fallback)
		}
		if !testTargetsActiveRoute(acc, proxy.RequestUsesSIWC(ctx, acc, model)) {
			if responsesTestQuotaFailure(resp, payload, !proxy.RequestUsesSIWC(ctx, acc, model)) {
				return "rate_limited", formatUpstreamTestError(payload, fallback)
			}
			return "failed", formatUpstreamTestError(payload, fallback)
		}
		return h.batchTestTerminalFailure(acc, resp, model, payload, fallback)
	}

	readErr := proxy.ReadSSEStream(resp.Body, func(data []byte) bool {
		lastUpstreamEvent = append(lastUpstreamEvent[:0], data...)
		eventType := gjson.GetBytes(data, "type").String()
		output.observeResponses(data)

		switch eventType {
		case "response.output_text.delta":
			if gjson.GetBytes(data, "delta").String() != "" {
				hasContent = true
			}
		case "response.output_text.done":
			if !hasContent && gjson.GetBytes(data, "text").String() != "" {
				hasContent = true
			}
		case "response.content_part.done":
			if !hasContent && gjson.GetBytes(data, "part.text").String() != "" {
				hasContent = true
			}
		case "response.output_item.done":
			if !hasContent && extractOutputItemText(gjson.GetBytes(data, "item")) != "" {
				hasContent = true
			}
		case "response.completed":
			gotTerminal = true
			if status := gjson.GetBytes(data, "response.status").String(); status == "failed" || status == "incomplete" {
				resultStatus, resultMessage = terminalFailure(data, "上游返回 "+status)
				return false
			}
			if !hasContent && extractCompletedOutputText(data) != "" {
				hasContent = true
			}
			if !hasContent {
				resultStatus = "failed"
				resultMessage = formatNoOutputUpstreamError(data)
				return false
			}
			resultStatus = "success"
			resultMessage = "测试通过"
			return false
		case "response.failed", "response.incomplete":
			gotTerminal = true
			resultStatus, resultMessage = terminalFailure(data, "上游返回 response.failed")
			return false
		case "error", "response.error":
			gotTerminal = true
			resultStatus, resultMessage = terminalFailure(data, "上游返回 error 事件")
			return false
		}
		return true
	})

	if readErr != nil {
		return h.handleBatchTestReadError(ctx, acc, readErr)
	}
	if resultStatus != "" {
		return resultStatus, resultMessage
	}
	if !gotTerminal {
		msg := formatMissingTerminalUpstreamError(lastUpstreamEvent)
		return "failed", msg
	}
	msg := "上游测试未返回明确结果"
	return "failed", msg
}

func (h *Handler) batchTestTerminalFailure(acc *auth.Account, resp *http.Response, model string, payload []byte, fallback string) (string, string) {
	message := formatUpstreamTestError(payload, fallback)
	if h.applyResponsesUsageLimitFailure(acc, resp, model, payload) {
		return "rate_limited", message
	}
	h.markBatchTestStreamFailure(acc, message, payload)
	return "failed", message
}

func (h *Handler) markBatchTestStreamFailure(acc *auth.Account, message string, payload []byte) {
	if h == nil || h.store == nil || acc == nil || !shouldMarkBatchTestAccountError(http.StatusOK, payload) {
		return
	}
	switch acc.RuntimeStatus() {
	case "active", "ready", "refreshing", "error":
		h.store.MarkError(acc, "批量测试失败: "+message)
	}
}

func readBatchTestErrorBody(ctx context.Context, body io.Reader) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(body, 64<<10))
}

func (h *Handler) handleBatchTestReadError(ctx context.Context, acc *auth.Account, err error) (string, string) {
	observeSIWCTestError(ctx, err)
	if msg, ok := batchTestContextFailure(ctx, err); ok {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && (!proxy.RequestUsesSIWC(ctx, acc, "") || acc.UsesSIWCInference()) {
			h.store.ReportRequestFailure(acc, "timeout", batchTestAccountTimeout)
		}
		return "failed", msg
	}
	return "failed", err.Error()
}

func batchTestContextFailure(ctx context.Context, err error) (string, bool) {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Sprintf("测试超时: %s 内未完成", batchTestAccountTimeout), true
	}
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return "测试已取消", true
	}
	return "", false
}

func shouldMarkBatchTestAccountError(statusCode int, body []byte) bool {
	if statusCode == http.StatusOK {
		for _, path := range []string{
			"response.status_details.error.code", "response.status_details.error.type",
			"response.error.code", "response.error.type", "error.code", "error.type",
		} {
			switch strings.ToLower(strings.TrimSpace(gjson.GetBytes(body, path).String())) {
			case "invalid_grant", "invalid_client", "unauthorized_client", "access_denied",
				"authentication_error", "invalid_api_key", "unauthorized", "invalid_token", "token_invalid",
				"token_revoked", "token_expired", "access_token_expired", "refresh_token_invalidated",
				"account_banned", "account_deactivated", "account_disabled", "account_suspended",
				"organization_disabled", "workspace_deactivated", "deactivated_workspace",
				"unsupported_country_region_territory":
				return true
			}
		}
		return false
	}
	msg := strings.ToLower(string(body))
	if statusCode == http.StatusPaymentRequired {
		return true
	}
	if statusCode == http.StatusForbidden {
		return true
	}
	if statusCode == http.StatusBadRequest {
		for _, needle := range []string{
			"invalid_grant",
			"invalid_client",
			"unauthorized_client",
			"access_denied",
			"account_deactivated",
			"unsupported_country_region_territory",
		} {
			if strings.Contains(msg, needle) {
				return true
			}
		}
	}
	return false
}
