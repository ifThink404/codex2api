package proxy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const (
	promptConversationLockedReasonCode = "conversation_cyber_locked"
	promptUpstreamBioPolicyReasonCode  = "upstream_bio_policy"
	promptFingerprintReplayReasonCode  = "fingerprint_replay_cooldown"
	promptConversationLockedMessage    = "当前对话因上游 CYB 已锁定"
	promptUserCyberCooldownReasonCode  = "user_cyber_cooldown"
	promptUserCyberCooldownMessage     = "当前用户因上游 CYB 处于安全冷却中"
	promptConversationLockCacheTTL     = 30 * time.Second
)

type promptCyberRestriction struct {
	ReasonCode        string
	Message           string
	Scope             string
	LockedAt          time.Time
	ExpiresAt         time.Time
	RetryAfterSeconds int64
	IncidentID        string
	DecisionID        string
	RequestID         string
	AuditReference    string
	TriggerReasonCode string
}

type promptConversationLockIdentity struct {
	Kind               string
	LockKey            string
	Platform           string
	NewAPIUserID       string
	GatewayUserID      string
	SessionFingerprint string
	SessionHash        string
}

func verifiedPromptUserCooldownIdentity(c *gin.Context, policyContext verifiedNewAPIPolicyContext) (promptConversationLockIdentity, bool) {
	if c == nil || !policyContext.MetaVerified {
		return promptConversationLockIdentity{}, false
	}
	platform := normalizedNewAPIPlatform(policyContext.Platform)
	userID := strings.TrimSpace(policyContext.Identity.UserID)
	if platform == "" || userID == "" {
		return promptConversationLockIdentity{}, false
	}
	digest := sha256.Sum256([]byte("prompt-user-cooldown-v1\x00" + platform + "\x00" + userID))
	return promptConversationLockIdentity{
		Kind:    database.PromptConversationLockIdentityNewAPI,
		LockKey: hex.EncodeToString(digest[:]), Platform: platform, NewAPIUserID: userID,
	}, true
}

// promptConversationLockFallbackPlatform 标记降级身份来源,避免与真实 NewAPI
// 平台代码混淆。
const promptConversationLockFallbackPlatform = "codex-local"

// promptSessionFingerprint32 产出 32 位十六进制会话指纹,与 NewAPI 透传指纹的
// 长度约定一致,因此降级身份可以复用同一套存储与校验不变量。
func promptSessionFingerprint32(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("prompt-conversation-session-v1\x00" + strings.TrimSpace(value)))
	return hex.EncodeToString(sum[:16])
}

// Preserve existing lock keys for legacy carriers, then use the same validated
// native graph as scheduling for modern header/body turn metadata. Never use a
// shared prompt_cache_key or an upstream-generated session as a lock identity.
func promptConversationSessionSignal(c *gin.Context) string {
	if c == nil {
		return ""
	}
	if state, captured := promptSessionIngress(c); captured {
		return state.sessionSignal
	}
	body := ingressRequestBody(c, nil)
	if c.Request != nil && isResponsesWebSocketUpgradeRequest(c.Request) &&
		strings.EqualFold(gjson.GetBytes(body, "type").String(), "response.create") &&
		(gjson.GetBytes(body, "client_metadata").Exists() || gjson.GetBytes(body, "response.client_metadata").Exists()) {
		return promptConversationMetadataSessionSignal(c, body)
	}
	if value := promptSessionID(c); value != "" {
		return value
	}
	for _, path := range []string{"client_metadata.x-codex-window-id", "client_metadata.x-codex-installation-id"} {
		if value := strings.TrimSpace(gjson.GetBytes(body, path).String()); value != "" {
			return value
		}
	}
	for _, name := range []string{"X-Codex-Window-Id", "X-Codex-Installation-Id", "Thread-Id"} {
		if value := strings.TrimSpace(c.GetHeader(name)); value != "" {
			return value
		}
	}
	return promptConversationMetadataSessionSignal(c, body)
}

func promptConversationMetadataSessionSignal(c *gin.Context, body []byte) string {
	if c == nil || c.Request == nil {
		return ""
	}
	// Feed only metadata into the shared graph resolver. Its JSON validation
	// must not rescan/copy the full conversation for every lock lookup.
	metadata := gjson.GetBytes(body, "client_metadata")
	frame := strings.EqualFold(gjson.GetBytes(body, "type").String(), "response.create")
	var nested gjson.Result
	if frame {
		nested = gjson.GetBytes(body, "response.client_metadata")
	}
	headers := c.Request.Header
	// WS upgrade metadata belongs to the connection, not necessarily this turn.
	// An explicit frame identity takes precedence just as in root resolution.
	if frame && isResponsesWebSocketUpgradeRequest(c.Request) && (metadata.Exists() || nested.Exists()) {
		headers = nil
	}
	if headers.Get(codexTurnMetadataHeader) == "" && !metadata.Exists() && !nested.Exists() {
		return ""
	}
	projection := make(map[string]json.RawMessage, 3)
	if metadata.Exists() {
		projection["client_metadata"] = json.RawMessage(metadata.Raw)
	}
	if nested.Exists() {
		projection["type"] = json.RawMessage(`"response.create"`)
		projection["response"] = json.RawMessage(`{"client_metadata":` + nested.Raw + `}`)
	}
	projected, err := json.Marshal(projection)
	if err != nil {
		return ""
	}
	root := resolveRequestRootSessionIdentity(headers, projected)
	if root.stable && !root.conflict && (root.identityCarrier == "session_graph" || root.userSessionOnly) {
		return root.sessionID
	}
	return ""
}

// promptConversationLockFallbackSessionHash 统一 codex-local 降级身份的 session
// hash 派生。锁表和审计日志必须使用同一条信号提取与指纹链路，后台才能用审计
// 记录里的 session_hash 定位并解锁对应会话。
func promptConversationLockFallbackSessionHash(c *gin.Context) string {
	return hashRiskIdentity(promptSessionFingerprint32(promptConversationSessionSignal(c)))
}

func verifiedPromptConversationLockIdentity(c *gin.Context, policyContext verifiedNewAPIPolicyContext) (promptConversationLockIdentity, bool) {
	if c == nil || !policyContext.MetaVerified {
		return promptConversationLockIdentity{}, false
	}
	platform := normalizedNewAPIPlatform(policyContext.Platform)
	userID := strings.TrimSpace(policyContext.Identity.UserID)
	fingerprint := strings.ToLower(strings.TrimSpace(policyContext.Meta.SessionFingerprint))
	if platform == "" || userID == "" || len(fingerprint) != 32 {
		return promptConversationLockIdentity{}, false
	}
	lockMaterial := "prompt-conversation-lock-v1\x00" + platform + "\x00" + userID + "\x00" + fingerprint
	if policyContext.Meta.ChannelID > 0 {
		lockMaterial = "prompt-conversation-lock-v2\x00" + platform + "\x00" + userID + "\x00" + strconv.Itoa(policyContext.Meta.ChannelID) + "\x00" + fingerprint
	}
	digest := sha256.Sum256([]byte(lockMaterial))
	return promptConversationLockIdentity{
		Kind:    database.PromptConversationLockIdentityNewAPI,
		LockKey: hex.EncodeToString(digest[:]), Platform: platform, NewAPIUserID: userID,
		SessionFingerprint: fingerprint, SessionHash: hashRiskIdentity(fingerprint),
	}, true
}

func promptConversationLockTTL(cfg promptfilter.Config) time.Duration {
	hours := promptfilter.NormalizeAdvancedConfig(cfg.Advanced).Enforcement.ConversationLockTTLHours
	return time.Duration(hours) * time.Hour
}

func promptUserCyberCooldownTTL(cfg promptfilter.Config) time.Duration {
	minutes := promptfilter.NormalizeAdvancedConfig(cfg.Advanced).Enforcement.UserCyberCooldownMinutes
	return time.Duration(minutes) * time.Minute
}

func promptConversationLockExpired(item *database.PromptConversationLock, ttl time.Duration) bool {
	return !promptConversationLockApplies(item) || (ttl > 0 && !item.LockedAt.After(time.Now().UTC().Add(-ttl)))
}

// Historical local-rule locks remain available to administrators, but the
// upstream-conversation-lock switch must never enforce them as CYB locks.
func promptConversationLockApplies(item *database.PromptConversationLock) bool {
	if item == nil || strings.HasPrefix(item.DecisionID, "local-block:") {
		return false
	}
	// Persisted local matches from previous versions are not proof of an
	// upstream refusal, even when switching back to strict protection.
	// Older gateway cooldowns did not retain whether the trigger was
	// a local match or a refusal. Keep the audit row, require provenance
	// before enforcing it. Native upstream conversation locks are separate.
	if strings.HasPrefix(item.DecisionID, "anti-cyber:") || strings.HasPrefix(item.DecisionID, "anti-cyber-cooldown:") {
		return false
	}
	if strings.HasPrefix(item.DecisionID, confirmedCooldownPrefix) && !CurrentAntiCyberConfig().ActorCooldownActive() {
		return false
	}
	switch item.ReasonCode {
	case "", newAPIUpstreamCyberPolicyReasonCode, promptUpstreamBioPolicyReasonCode,
		upstreamPromptSafetyReason, promptFingerprintReplayReasonCode, promptUserCyberCooldownReasonCode, promptConversationLockedReasonCode,
		"cyber_policy_blocked", "cyber_cluster_quarantined", "actor_cyber_cooldown":
		return true
	default:
		return false
	}
}

func promptCyberRestrictionDecision(item *database.PromptConversationLock, cfg promptfilter.Config) promptCyberRestriction {
	result := promptCyberRestriction{
		ReasonCode: promptConversationLockedReasonCode,
		Message:    promptConversationLockedMessage,
		Scope:      database.PromptConversationRestrictionScopeConversation,
	}
	ttl := promptConversationLockTTL(cfg)
	if item != nil {
		result.LockedAt = item.LockedAt.UTC()
		result.IncidentID = strings.TrimSpace(item.IncidentID)
		result.DecisionID = strings.TrimSpace(item.DecisionID)
		result.RequestID = strings.TrimSpace(item.RequestID)
		result.TriggerReasonCode = strings.TrimSpace(item.ReasonCode)
		if item.TriggerReasonCode != "" {
			result.TriggerReasonCode = item.TriggerReasonCode
		}
		result.AuditReference = result.IncidentID
		if result.AuditReference == "" {
			result.AuditReference = result.RequestID
		}
		// 旧版本的本地锁没有单独保存 request_id，但 decision_id 一直使用
		// local-block:<request_correlation_id>。兼容推导后，历史锁也能直接
		// 粘贴定位到原始审核日志，而不需要等待新数据产生。
		if result.AuditReference == "" && strings.HasPrefix(result.DecisionID, "local-block:") {
			result.AuditReference = strings.TrimSpace(strings.TrimPrefix(result.DecisionID, "local-block:"))
		}
		if item.ReasonCode == promptUserCyberCooldownReasonCode {
			result.ReasonCode = promptUserCyberCooldownReasonCode
			result.Scope = database.PromptConversationRestrictionScopeUserCooldown
			ttl = promptUserCyberCooldownTTL(cfg)
		} else if item.IdentityKind == database.PromptConversationLockIdentityFingerprintReplay || item.ReasonCode == promptFingerprintReplayReasonCode {
			result.ReasonCode = promptFingerprintReplayReasonCode
			result.Scope = database.PromptConversationRestrictionScopeFingerprintReplay
			ttl = promptUserCyberCooldownTTL(cfg)
		}
	}
	if !result.LockedAt.IsZero() && ttl > 0 {
		result.ExpiresAt = result.LockedAt.Add(ttl)
		remaining := time.Until(result.ExpiresAt)
		if remaining > 0 {
			result.RetryAfterSeconds = int64((remaining + time.Second - 1) / time.Second)
		}
	}
	if result.Scope == database.PromptConversationRestrictionScopeUserCooldown {
		result.Message = "当前用户因上游 CYB 处于安全冷却中"
	} else if result.Scope == database.PromptConversationRestrictionScopeFingerprintReplay {
		result.Message = "当前请求因上游 CYB 处于安全冷却中"
	} else if result.TriggerReasonCode != "" && result.TriggerReasonCode != newAPIUpstreamCyberPolicyReasonCode && result.TriggerReasonCode != promptUpstreamBioPolicyReasonCode {
		result.Message = "当前对话因本地高风险规则已锁定"
	} else {
		result.Message = promptConversationLockedMessage
	}
	if result.TriggerReasonCode == promptUpstreamBioPolicyReasonCode {
		result.Message = strings.ReplaceAll(result.Message, "上游 CYB", "上游生物安全策略（BIO）")
	}
	if result.TriggerReasonCode == upstreamPromptSafetyReason {
		result.ReasonCode = promptSafetyLockedReason
		result.Message = "当前对话因上游安全拒绝已锁定"
	}
	return result
}

func promptCyberRestrictionDetails(restriction promptCyberRestriction, signedDetails gin.H) gin.H {
	// Keep policy provenance/expiry/audit fields in administrator diagnostics.
	// Signed gateway metadata still travels through its authenticated headers.
	return gin.H{"reason_code": restriction.ReasonCode, "retry": "stop"}
}

func promptCyberRestrictionAPIError(restriction promptCyberRestriction, signedDetails gin.H) *api.APIError {
	return api.NewAPIErrorWithDetails(
		api.ErrorCode(restriction.ReasonCode), restriction.Message,
		api.ErrorTypeInvalidRequest, promptCyberRestrictionDetails(restriction, signedDetails),
	)
}

func writePromptCyberRestrictionHeaders(c *gin.Context, restriction promptCyberRestriction) {
	if c == nil {
		return
	}
	c.Header("X-Should-Retry", "false")
	if restriction.ReasonCode == promptSafetyLockedReason {
		c.Header("X-Should-Retry", "false")
		expires := restriction.ExpiresAt
		diagnostic := &database.PromptSafetyDiagnostic{Reason: upstreamPromptSafetyReason, UpstreamCode: "invalid_prompt", LockResult: "active_lock", Locked: true, Retry: "stop", ExpiresAt: &expires}
		c.Set(upstreamPromptSafetyContextKey, diagnostic)
		usageRequestDiagnosticState(c).PromptSafety = diagnostic
	}
}

func (h *Handler) sendNewAPIPromptCyberRestriction(c *gin.Context, cfg promptfilter.Config, decision promptfilter.Decision, verdict promptfilter.Verdict, body []byte, endpoint, model string, signedBody []byte, restriction promptCyberRestriction) bool {
	policyContext, verified := h.verifyNewAPIPolicyContext(c, cfg.Advanced.NewAPI, signedBody)
	if !verified {
		return false
	}
	metadata := buildNewAPIPolicyDecisionMetadataWithSecret(policyContext.Identity, decision, verdict, cfg, body, endpoint, model, "", policyContext.VerificationSecret)
	writeNewAPIPolicyDecisionHeaders(c, metadata)
	writePromptCyberRestrictionHeaders(c, restriction)
	apiErr := promptCyberRestrictionAPIError(restriction, newAPIPolicyDecisionDetails(metadata))
	if requestUsesAnthropicErrorEnvelope(c) {
		c.JSON(http.StatusBadRequest, gin.H{"type": "error", "error": gin.H{
			"type": string(apiErr.Type), "message": apiErr.Message, "details": apiErr.Details,
		}})
		return true
	}
	api.SendErrorWithStatus(c, apiErr, http.StatusBadRequest)
	return true
}

func promptCyberRestrictionLock(item *database.PromptConversationLock, exactConversation bool) *database.PromptConversationLock {
	if item == nil {
		return nil
	}
	copy := *item
	copy.TriggerReasonCode = item.ReasonCode
	if exactConversation {
		if item.IdentityKind == database.PromptConversationLockIdentityFingerprintReplay {
			copy.ReasonCode = promptFingerprintReplayReasonCode
		} else {
			copy.ReasonCode = promptConversationLockedReasonCode
		}
	} else {
		copy.ReasonCode = promptUserCyberCooldownReasonCode
	}
	return &copy
}

// promptConversationLockFallbackIdentity 在没有 NewAPI 透传签名时,用下游
// API Key 加 Codex 自带会话标识构成锁定身份。没有这条降级路径,未接 NewAPI 的
// 部署完全无法锁定会话,拦截就只能逐条命中,无法封死一个正在试探的会话。
func promptConversationLockFallbackIdentity(c *gin.Context) (promptConversationLockIdentity, bool) {
	if c == nil {
		return promptConversationLockIdentity{}, false
	}
	identity, ok := promptConversationLockFallbackIdentityForSession(requestAPIKeyID(c), promptConversationSessionSignal(c))
	if ok {
		identity.GatewayUserID = trustedGatewayUserID(c)
	}
	return identity, ok
}

func promptConversationLockFallbackIdentityForSession(apiKeyID int64, session string) (promptConversationLockIdentity, bool) {
	fingerprint := promptSessionFingerprint32(session)
	if apiKeyID == 0 || len(fingerprint) != 32 {
		return promptConversationLockIdentity{}, false
	}
	subject := fmt.Sprintf("apikey:%d", apiKeyID)
	digest := sha256.Sum256([]byte("prompt-conversation-lock-v1\x00" +
		database.PromptConversationLockIdentityCodexSession + "\x00" + subject + "\x00" + fingerprint))
	return promptConversationLockIdentity{
		Kind:               database.PromptConversationLockIdentityCodexSession,
		LockKey:            hex.EncodeToString(digest[:]),
		Platform:           promptConversationLockFallbackPlatform,
		NewAPIUserID:       subject,
		SessionFingerprint: fingerprint,
		SessionHash:        hashRiskIdentity(fingerprint),
	}, true
}

// promptConversationFingerprintReplayIdentity is the last-resort identity for
// unsigned requests that have neither a verified NewAPI user nor a stable
// Codex session signal. It requires the client IP hash and scopes the lock to
// the API key, so a shared key cannot be globally blocked.
func (h *Handler) promptConversationFingerprintReplayIdentity(c *gin.Context, signedBody []byte, endpoint, model string) (promptConversationLockIdentity, bool) {
	if h == nil || c == nil {
		return promptConversationLockIdentity{}, false
	}
	apiKeyID := requestAPIKeyID(c)
	if apiKeyID == 0 {
		return promptConversationLockIdentity{}, false
	}
	audit := h.capturePromptFilterAuditContext(c)
	clientIPHash := strings.TrimSpace(audit.ClientIPHash)
	if clientIPHash == "" {
		return promptConversationLockIdentity{}, false
	}
	fingerprint := h.promptConversationReplayFingerprint(c, signedBody, endpoint, model)
	if len(fingerprint) != sha256.Size*2 {
		return promptConversationLockIdentity{}, false
	}
	subject := fmt.Sprintf("apikey:%d:ip:%s", apiKeyID, clientIPHash)
	scope := strings.Join([]string{subject, fingerprint}, "\x00")
	return promptConversationLockIdentity{
		Kind:               database.PromptConversationLockIdentityFingerprintReplay,
		LockKey:            promptfilter.StableEvidenceFingerprint("prompt-fingerprint-replay-lock", scope),
		Platform:           "codex-fingerprint",
		NewAPIUserID:       subject,
		SessionFingerprint: fingerprint[:32],
		SessionHash:        fingerprint,
	}, true
}

func (h *Handler) promptConversationReplayFingerprint(c *gin.Context, signedBody []byte, endpoint, model string) string {
	if c == nil || h == nil {
		return ""
	}
	if _, exists := c.Get("raw_body"); !exists {
		if body := ingressRequestBody(c, signedBody); len(body) > 0 {
			setRawRequestBody(c, body)
		}
	}
	body := ingressRequestBody(c, signedBody)
	if len(body) == 0 {
		if raw, exists := c.Get("raw_body"); exists {
			body, _ = raw.([]byte)
		}
	}
	if strings.TrimSpace(endpoint) == "" {
		endpoint = "/v1/responses"
	}
	if strings.TrimSpace(model) == "" {
		model = strings.TrimSpace(gjson.GetBytes(body, "model").String())
	}
	captured, ok := h.promptRuleLearningEvidenceForUpstreamFailure(c, endpoint, model)
	if !ok {
		return ""
	}
	learningSourceText := strings.TrimSpace(envelopeDirectCurrentUserText(captured.Envelope))
	if learningSourceText == "" && captured.PrimaryOrigin == string(promptfilter.OriginApplicationCandidate) {
		learningSourceText = strings.TrimSpace(captured.Text)
	}
	if learningSourceText == "" && len(captured.Envelope.Segments) == 0 {
		learningSourceText = strings.TrimSpace(captured.Text)
	}
	if learningSourceText == "" {
		_, learningSourceText = promptPolicyLearningContext(captured.Envelope)
	}
	return promptfilter.PromptEvidenceFingerprint(learningSourceText)
}

func (h *Handler) unsignedUpstreamCyberLockIdentity(c *gin.Context, signedBody []byte, endpoint, model string) (promptConversationLockIdentity, string, bool) {
	if identity, ok := promptConversationLockFallbackIdentity(c); ok {
		return identity, newAPIUpstreamCyberPolicyReasonCode, true
	}
	if identity, ok := h.promptConversationFingerprintReplayIdentity(c, signedBody, endpoint, model); ok {
		return identity, promptFingerprintReplayReasonCode, true
	}
	return promptConversationLockIdentity{}, "", false
}

// resolvePromptConversationLockIdentity 优先使用已验证的 NewAPI 身份,缺失时
// 退化到 Codex 会话身份。NewAPI 场景的行为与升级前一致。
func (h *Handler) resolvePromptConversationLockIdentity(c *gin.Context, cfg promptfilter.Config, signedBody []byte) (promptConversationLockIdentity, bool) {
	if h == nil || c == nil {
		return promptConversationLockIdentity{}, false
	}
	if policyContext, verified := h.verifyNewAPIPolicyContext(c, cfg.Advanced.NewAPI, signedBody); verified {
		if identity, ok := verifiedPromptConversationLockIdentity(c, policyContext); ok {
			return identity, true
		}
	}
	return promptConversationLockFallbackIdentity(c)
}

// 指纹重放冷却的存在性闸门:回退身份需要构建完整请求 envelope(全量 body
// 遍历与脱敏),而绝大多数时间全局根本没有活动的指纹冷却。以短 TTL 缓存
// "是否存在活动指纹锁"的结论,把每请求的 envelope 构建换成至多每 10 秒一次
// 的轻量存在性查询。本实例新建指纹锁时立即置位;跨实例的新锁最多延迟一个
// 闸门 TTL 才可见,对 best-effort 冷却可接受。
const promptFingerprintReplayGateTTL = 10 * time.Second

func (h *Handler) hasActiveFingerprintReplayLocks(ctx context.Context, cooldownTTL time.Duration) bool {
	if h == nil || h.db == nil || cooldownTTL <= 0 {
		return false
	}
	now := time.Now()
	h.fpReplayGateMu.Lock()
	if !h.fpReplayGateAt.IsZero() && now.Sub(h.fpReplayGateAt) < promptFingerprintReplayGateTTL {
		active := h.fpReplayGateActive
		h.fpReplayGateMu.Unlock()
		return active
	}
	h.fpReplayGateMu.Unlock()
	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	active, err := h.db.HasActivePromptFingerprintReplayLocks(checkCtx, cooldownTTL)
	if err != nil {
		// 查询失败不缓存结论,并按"可能有锁"放行后续检查:冷却语义优先于省 CPU。
		return true
	}
	h.fpReplayGateMu.Lock()
	h.fpReplayGateAt = now
	h.fpReplayGateActive = active
	h.fpReplayGateMu.Unlock()
	return active
}

func (h *Handler) markFingerprintReplayLockCreated() {
	if h == nil {
		return
	}
	h.fpReplayGateMu.Lock()
	h.fpReplayGateAt = time.Now()
	h.fpReplayGateActive = true
	h.fpReplayGateMu.Unlock()
}

func (h *Handler) activePromptConversationLock(c *gin.Context, cfg promptfilter.Config, signedBody []byte, endpoint, model string) (*database.PromptConversationLock, bool) {
	if h == nil || h.db == nil || c == nil || !cfg.Advanced.Enforcement.ConversationLockEnabled {
		return nil, false
	}
	lockTTL := promptConversationLockTTL(cfg)
	policyContext, verified := h.verifyNewAPIPolicyContext(c, cfg.Advanced.NewAPI, signedBody)
	if verified {
		userIdentity, ok := verifiedPromptUserCooldownIdentity(c, policyContext)
		if !ok {
			return nil, false
		}
		conversationIdentity, hasConversationIdentity := verifiedPromptConversationLockIdentity(c, policyContext)
		lockKey := ""
		if hasConversationIdentity {
			lockKey = conversationIdentity.LockKey
		}
		if hasConversationIdentity && h.cache != nil {
			if raw, found, err := h.cache.GetRuntime(c.Request.Context(), database.PromptConversationLockCacheNamespace, conversationIdentity.LockKey); err == nil && found {
				var item database.PromptConversationLock
				if json.Unmarshal(raw, &item) == nil && item.Status == database.PromptConversationLockStatusActive && !promptConversationLockExpired(&item, lockTTL) {
					return promptCyberRestrictionLock(&item, true), true
				}
				_ = h.cache.DeleteRuntime(c.Request.Context(), database.PromptConversationLockCacheNamespace, conversationIdentity.LockKey)
			}
		}
		ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
		defer cancel()
		item, exactConversation, err := h.db.GetActivePromptConversationRestriction(
			ctx, lockKey, userIdentity.Platform, userIdentity.NewAPIUserID,
			lockTTL, promptUserCyberCooldownTTL(cfg),
		)
		if err == nil && !promptConversationLockApplies(item) && promptUserCyberCooldownTTL(cfg) > 0 {
			// A retained historical local lock must not mask a separate genuine
			// upstream user cooldown. Only this legacy case needs a second read.
			item, exactConversation, err = h.db.GetActivePromptConversationRestriction(ctx, "", userIdentity.Platform, userIdentity.NewAPIUserID, lockTTL, promptUserCyberCooldownTTL(cfg))
		}
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false
		}
		if err != nil {
			log.Printf("check prompt conversation restriction failed identity=%s: %v", userIdentity.LockKey[:12], err)
			return nil, false
		}
		if !promptConversationLockApplies(item) {
			return nil, false
		}
		if exactConversation {
			h.cachePromptConversationLock(c.Request.Context(), item, lockTTL)
		}
		return promptCyberRestrictionLock(item, exactConversation), true
	}

	// 受信 X-Gateway-User-Id 在共享网关 Key 下提供单用户冷却隔离，不影响同 Key 其他用户。
	if gwUID := trustedGatewayUserID(c); gwUID != "" && promptUserCyberCooldownTTL(cfg) > 0 && CurrentAntiCyberConfig().ActorCooldownActive() {
		apiKeyID := requestAPIKeyID(c)
		subject := fmt.Sprintf("gw:%d:%s", apiKeyID, gwUID)
		ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
		gwItem, gwErr := h.db.GetActiveGatewayUserCooldown(ctx, subject, gwUID, promptUserCyberCooldownTTL(cfg))
		cancel()
		if gwErr == nil && promptConversationLockApplies(gwItem) {
			return promptCyberRestrictionLock(gwItem, false), true
		}
	}

	// 未接入签名 NewAPI 的部署只按 API Key + Codex 会话锁定当前会话；不应用
	// 用户级冷却，避免共享 Key 下不同用户相互影响。
	identity, ok := promptConversationLockFallbackIdentity(c)
	if !ok && h.hasActiveFingerprintReplayLocks(c.Request.Context(), promptUserCyberCooldownTTL(cfg)) {
		identity, ok = h.promptConversationFingerprintReplayIdentity(c, signedBody, endpoint, model)
	}
	if !ok {
		return nil, false
	}
	effectiveTTL := lockTTL
	if identity.Kind == database.PromptConversationLockIdentityFingerprintReplay {
		effectiveTTL = promptUserCyberCooldownTTL(cfg)
	}
	if h.cache != nil {
		if raw, found, err := h.cache.GetRuntime(c.Request.Context(), database.PromptConversationLockCacheNamespace, identity.LockKey); err == nil && found {
			var item database.PromptConversationLock
			if json.Unmarshal(raw, &item) == nil && item.Status == database.PromptConversationLockStatusActive && !promptConversationLockExpired(&item, effectiveTTL) {
				return promptCyberRestrictionLock(&item, true), true
			}
			_ = h.cache.DeleteRuntime(c.Request.Context(), database.PromptConversationLockCacheNamespace, identity.LockKey)
		}
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	item, err := h.db.GetActivePromptConversationLockWithTTL(ctx, identity.LockKey, effectiveTTL)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false
	}
	if err != nil {
		log.Printf("check fallback prompt conversation lock failed identity=%s: %v", identity.LockKey[:12], err)
		return nil, false
	}
	if !promptConversationLockApplies(item) {
		return nil, false
	}
	h.cachePromptConversationLock(c.Request.Context(), item, effectiveTTL)
	return promptCyberRestrictionLock(item, true), true
}

func (h *Handler) cachePromptConversationLock(ctx context.Context, item *database.PromptConversationLock, lockTTL time.Duration) {
	if h == nil || h.cache == nil || item == nil || item.Status != database.PromptConversationLockStatusActive {
		return
	}
	cacheTTL := promptConversationLockCacheTTL
	if lockTTL > 0 {
		remaining := time.Until(item.LockedAt.Add(lockTTL))
		if remaining <= 0 {
			return
		}
		if remaining < cacheTTL {
			cacheTTL = remaining
		}
	}
	raw, err := json.Marshal(item)
	if err == nil {
		_ = h.cache.SetRuntime(ctx, database.PromptConversationLockCacheNamespace, item.LockKey, raw, cacheTTL)
	}
}

func (h *Handler) lockPromptConversationAfterUpstreamCYB(c *gin.Context, endpoint, model, incidentID string, metadata newAPIPolicyDecisionMetadata) bool {
	if h == nil || h.db == nil || c == nil || metadata.ReasonCode != newAPIUpstreamCyberPolicyReasonCode || metadata.DecisionID == "" {
		return false
	}
	cfg := h.promptFilterConfigForRequest(c)
	if !cfg.Advanced.Enforcement.ConversationLockEnabled {
		return false
	}
	policyContext, verified := h.verifyNewAPIPolicyContext(c, cfg.Advanced.NewAPI, ingressRequestBody(c, nil))
	identity := promptConversationLockIdentity{}
	exactConversation := false
	if verified {
		userIdentity, ok := verifiedPromptUserCooldownIdentity(c, policyContext)
		if !ok {
			return false
		}
		identity = userIdentity
		if conversationIdentity, ok := verifiedPromptConversationLockIdentity(c, policyContext); ok {
			identity = conversationIdentity
			exactConversation = true
		}
	} else {
		var ok bool
		identity, ok = promptConversationLockFallbackIdentity(c)
		if !ok {
			return false
		}
		exactConversation = true
	}
	if !exactConversation && promptUserCyberCooldownTTL(cfg) <= 0 {
		return false
	}
	// An observed upstream rejection must survive a disconnected client. Detach
	// only this bounded persistence step; model requests keep their cancellation.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 3*time.Second)
	defer cancel()
	item, _, err := h.db.LockPromptConversation(ctx, database.PromptConversationLockInput{
		LockKey: identity.LockKey, IdentityKind: identity.Kind,
		Platform: identity.Platform, NewAPIUserID: identity.NewAPIUserID,
		GatewayUserID:      trustedGatewayUserID(c),
		SessionFingerprint: identity.SessionFingerprint, SessionHash: identity.SessionHash,
		IncidentID: incidentID, DecisionID: metadata.DecisionID, RequestID: metadata.RequestID,
		ReasonCode: upstreamPolicyLockReasonCode(metadata.UpstreamPolicyCode), Endpoint: endpoint, Model: model, LockedAt: time.Now().UTC(),
	})
	if err != nil {
		log.Printf("persist prompt conversation lock failed decision=%s: %v", metadata.DecisionID, err)
		return false
	}
	if !exactConversation {
		return false
	}
	h.cachePromptConversationLock(ctx, item, promptConversationLockTTL(cfg))
	return item != nil && item.Status == database.PromptConversationLockStatusActive
}

// lockPromptConversationAfterUnsignedUpstreamCYB applies only a scoped
// session/fingerprint replay lock. It never emits a NewAPI strike because the
// request has no verified identity. A stable Codex session gets conversation
// scope; otherwise the exact prompt fingerprint is paired with API key + IP.
func (h *Handler) lockPromptConversationAfterUnsignedUpstreamCYB(c *gin.Context, endpoint, model, incidentID string, errorCodes ...string) bool {
	if h == nil || h.db == nil || c == nil {
		return false
	}
	cfg := h.promptFilterConfigForRequest(c)
	if !cfg.Advanced.Enforcement.ConversationLockEnabled {
		recordPromptSessionLockResult(c, "disabled")
		return false
	}
	signedBody := ingressRequestBody(c, nil)
	identity, reasonCode, ok := h.unsignedUpstreamCyberLockIdentity(c, signedBody, endpoint, model)
	if !ok {
		recordPromptSessionLockResult(c, "identity_unavailable")
		return false
	}
	if identity.Kind == database.PromptConversationLockIdentityFingerprintReplay && promptUserCyberCooldownTTL(cfg) <= 0 {
		recordPromptSessionLockResult(c, "replay_cooldown_disabled")
		return false
	}
	if len(errorCodes) > 0 && errorCodes[0] == "bio_policy" {
		reasonCode = promptUpstreamBioPolicyReasonCode
	}
	requestID := ensurePromptPolicyRequestCorrelationID(c)
	// Unsigned session/replay locks must also persist after a client disconnect.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 3*time.Second)
	defer cancel()
	item, _, err := h.db.LockPromptConversation(ctx, database.PromptConversationLockInput{
		LockKey: identity.LockKey, IdentityKind: identity.Kind,
		Platform: identity.Platform, NewAPIUserID: identity.NewAPIUserID,
		GatewayUserID:      identity.GatewayUserID,
		SessionFingerprint: identity.SessionFingerprint, SessionHash: identity.SessionHash,
		IncidentID: incidentID, DecisionID: "upstream-cy:" + requestID, RequestID: requestID,
		ReasonCode: reasonCode, Endpoint: endpoint, Model: model, LockedAt: time.Now().UTC(),
	})
	if err != nil {
		log.Printf("persist unsigned upstream CY replay lock failed request=%s: %v", requestID, err)
		recordPromptSessionLockResult(c, "storage_error")
		return false
	}
	lockTTL := promptConversationLockTTL(cfg)
	if identity.Kind == database.PromptConversationLockIdentityFingerprintReplay {
		lockTTL = promptUserCyberCooldownTTL(cfg)
		h.markFingerprintReplayLockCreated()
	}
	h.cachePromptConversationLock(ctx, item, lockTTL)
	if item != nil && item.Status == database.PromptConversationLockStatusActive {
		recordPromptSessionLockResult(c, "locked")
	} else {
		recordPromptSessionLockResult(c, "not_active")
	}
	return item != nil && item.Status == database.PromptConversationLockStatusActive
}

func upstreamPolicyLockReasonCode(errorCode string) string {
	if errorCode == "bio_policy" {
		return promptUpstreamBioPolicyReasonCode
	}
	return newAPIUpstreamCyberPolicyReasonCode
}

// promptGuardBlockHasLocalEvidence 判断最终 block 是否有本地检测证据(规则命中/
// 终局类别/分类器信号)支撑。仅由外部审核层产生的 block——审核模型对本地放行的
// 请求打了 flag,或 fail-closed 下审核调用本身失败——只拒绝当次请求,不触发会话
// 锁:概率型审核分数(如 moderation 各分类阈值)对正常会话存在误报,
// finalizePromptGuardDecision 也早已把这类命中归为不计违规笔数的弱证据。
// 一次误报锁死整段会话七天,代价与证据强度不匹配(issue #527)。
func promptGuardBlockHasLocalEvidence(decision promptfilter.Decision, verdict promptfilter.Verdict) bool {
	if verdict.LocalMode != "" || decision.AuxiliaryHighConfidence ||
		(decision.PrimaryOrigin != "" && decision.PrimaryOrigin != promptfilter.OriginCurrentUser) {
		return false
	}
	if decision.PrimaryDetector == promptGuardDetectorExternalReview {
		return false
	}
	if verdict.Reviewed && verdict.ReviewError != "" && len(verdict.Matched) == 0 &&
		!verdict.TerminalStrictHit && !verdict.TerminalCategoryHit {
		return false
	}
	return true
}

// Local checks may reject the current request when enabled, but the upstream
// conversation-lock setting never upgrades a local match into a durable lock.
func (h *Handler) lockPromptConversationOnLocalBlock(c *gin.Context, cfg promptfilter.Config, signedBody []byte, endpoint, model string, decision promptfilter.Decision, verdict promptfilter.Verdict) bool {
	return false
}

func (h *Handler) rejectLockedPromptConversation(c *gin.Context, cfg promptfilter.Config, signedBody, responseBody []byte, endpoint, model string) bool {
	if apiErr := h.promptManualWindowLockError(c, cfg, ingressRequestBody(c, responseBody), signedBody); apiErr != nil {
		status := http.StatusBadRequest
		if apiErr.Code == api.ErrCodeServiceUnavailable {
			status = http.StatusServiceUnavailable
		}
		if requestUsesAnthropicErrorEnvelope(c) {
			c.JSON(status, gin.H{"type": "error", "error": gin.H{"type": string(apiErr.Type), "message": apiErr.Message}})
		} else {
			api.SendErrorWithStatus(c, apiErr, status)
		}
		return true
	}
	item, locked, lockError := h.requestPromptConversationLock(c, cfg, ingressRequestBody(c, responseBody), signedBody, endpoint, model)
	if lockError != nil {
		status := http.StatusBadRequest
		if lockError.Code == api.ErrCodeServiceUnavailable {
			status = http.StatusServiceUnavailable
		}
		if requestUsesAnthropicErrorEnvelope(c) {
			c.JSON(status, gin.H{"type": "error", "error": gin.H{"type": string(lockError.Type), "message": lockError.Message}})
		} else {
			api.SendErrorWithStatus(c, lockError, status)
		}
		return true
	}
	if !locked {
		return false
	}
	if h.writeLockedConversationSoftLoopHTTP(c, responseBody, endpoint, model, item) {
		return true
	}
	restriction := promptCyberRestrictionDecision(item, cfg)
	if item != nil {
		if backoff, secs := h.recordAntiCyberLockRetry(c, "lock:"+item.LockKey); backoff {
			recordLockedConversationRejection(c, item, endpoint, model, http.StatusTooManyRequests)
			c.Header("X-Should-Retry", "false")
			c.Header("Retry-After", strconv.FormatInt(int64(secs), 10))
			apiErr := api.NewAPIErrorWithDetails(
				api.ErrorCode(restriction.ReasonCode),
				restriction.Message+"（高频重试已触发退避，请稍后再试）",
				api.ErrorTypeRateLimit,
				gin.H{"reason_code": restriction.ReasonCode, "retry": "backoff", "retry_after": secs, "strike_eligible": false},
			)
			if requestUsesAnthropicErrorEnvelope(c) {
				c.JSON(http.StatusTooManyRequests, gin.H{"type": "error", "error": gin.H{
					"type": string(apiErr.Type), "code": apiErr.Code, "message": apiErr.Message, "details": apiErr.Details,
				}})
			} else {
				api.SendErrorWithStatus(c, apiErr, http.StatusTooManyRequests)
			}
			return true
		}
	}
	recordLockedConversationRejection(c, item, endpoint, model, http.StatusBadRequest)
	profile := strings.ToLower(strings.TrimSpace(cfg.Advanced.Guard.DefaultProfile))
	switch profile {
	case promptfilter.GuardProfileBalanced, promptfilter.GuardProfileStrict, promptfilter.GuardProfileResearch:
	default:
		profile = promptfilter.GuardProfileBalanced
	}
	decision := promptfilter.Decision{
		Action: promptfilter.ActionBlock, Profile: profile,
		ReasonCode: restriction.ReasonCode, StrikeEligible: false, Terminal: true,
	}
	verdict := promptfilter.Verdict{Action: promptfilter.ActionBlock, Reason: restriction.Message, FullText: restriction.ReasonCode}
	if h.sendNewAPIPromptCyberRestriction(c, cfg, decision, verdict, responseBody, endpoint, model, signedBody, restriction) {
		return true
	}
	writePromptCyberRestrictionHeaders(c, restriction)
	apiErr := promptCyberRestrictionAPIError(restriction, nil)
	if requestUsesAnthropicErrorEnvelope(c) {
		c.JSON(http.StatusBadRequest, gin.H{"type": "error", "error": gin.H{
			"type": string(apiErr.Type), "message": apiErr.Message, "details": apiErr.Details,
		}})
		return true
	}
	api.SendErrorWithStatus(c, apiErr, http.StatusBadRequest)
	return true
}
