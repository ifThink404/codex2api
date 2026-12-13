package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/codex2api/security/anticyber"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

const (
	contextAntiCyberTurn          = "anti_cyber_turn"
	contextAntiCyberGatewayUserID = "anti_cyber_gateway_user_id"
	contextAntiCyberBlocked       = "anti_cyber_blocked"
	contextAntiCyberObserved      = "anti_cyber_observed"
)

var defaultAntiCyberEnginePtr atomic.Pointer[anticyber.Engine]

func init() {
	defaultAntiCyberEnginePtr.Store(anticyber.NewEngine(anticyber.DefaultConfig(), nil))
}

func antiCyberEngine() *anticyber.Engine {
	return defaultAntiCyberEnginePtr.Load()
}

// DefaultAntiCyberEngine exposes the process-wide anti-cyber engine to the admin control plane.
func DefaultAntiCyberEngine() *anticyber.Engine {
	return antiCyberEngine()
}

// Restore active state before serving requests. Slow historical review and
// legacy cleanup stay in the background.
func InitAntiCyberEngine(store anticyber.Store) {
	old := antiCyberEngine()
	cfg := anticyber.DefaultConfig()
	if old != nil {
		cfg = old.Config()
	}
	next := anticyber.NewEngine(cfg, store)
	if store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		loaded, err := next.RestorePersisted(ctx)
		cancel()
		if err != nil {
			log.Printf("[AntiCyber] active-state restore interrupted after %d keys, retrying during warmup: %v", loaded, err)
		} else {
			log.Printf("[AntiCyber] restored %d active keys", loaded)
		}
	}
	next.StartWarmup()
	defaultAntiCyberEnginePtr.Store(next)
}

func CurrentAntiCyberConfig() anticyber.Config {
	return antiCyberEngine().Config()
}

func UpdateAntiCyberConfig(cfg anticyber.Config) {
	antiCyberEngine().UpdateConfig(cfg)
}

// RequestAntiCyberBlocked reports whether the current request was rejected by anti-cyber.
func RequestAntiCyberBlocked(c *gin.Context) bool {
	if c == nil {
		return false
	}
	return c.GetBool(contextAntiCyberBlocked)
}

// trustedGatewayUserID validates X-Gateway-User-Id (single positive decimal) and
// trusts it only when the authenticated API key belongs to gateway_user_key_ids.
func trustedGatewayUserID(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return ""
	}
	if cached, exists := c.Get(contextAntiCyberGatewayUserID); exists {
		s, _ := cached.(string)
		return s
	}
	uid := ""
	apiKeyID := requestAPIKeyID(c)
	if row, ok := c.Get(contextAPIKeyRow); ok {
		if key, valid := row.(*database.APIKeyRow); valid && key != nil && key.ID > 0 {
			apiKeyID = key.ID
		}
	}
	if parsed := antiDistillGatewayUserID(c.Request.Header); parsed > 0 && antiCyberEngine().IsTrustedGatewayKey(apiKeyID) {
		uid = strconv.FormatInt(parsed, 10)
	}
	c.Set(contextAntiCyberGatewayUserID, uid)
	return uid
}

type antiCyberTurn struct {
	currentOnly bool
	transport   promptfilter.Transport
	rawBody     []byte
	endpoint    string
	model       string
	input       anticyber.RequestInput
	built       bool
	blocked     bool
}

func antiCyberTurnForContext(c *gin.Context) *antiCyberTurn {
	if c == nil {
		return nil
	}
	v, _ := c.Get(contextAntiCyberTurn)
	turn, _ := v.(*antiCyberTurn)
	return turn
}

func (h *Handler) buildAntiCyberInput(c *gin.Context, rawBody []byte, endpoint, model string, transport promptfilter.Transport) anticyber.RequestInput {
	engine := antiCyberEngine()
	currentOnly := engine != nil && engine.Config().ProtectionLevel == anticyber.ProtectionLight
	if turn := antiCyberTurnForContext(c); turn != nil {
		turn.currentOnly = currentOnly
		turn.transport = transport
	}
	return h.buildAntiCyberInputScoped(c, rawBody, endpoint, model, transport, !currentOnly)
}

func (h *Handler) buildAntiCyberInputScoped(c *gin.Context, rawBody []byte, endpoint, model string, transport promptfilter.Transport, includeRecent bool) anticyber.RequestInput {
	in := anticyber.RequestInput{
		RequestID:     ensurePromptPolicyRequestCorrelationID(c),
		Endpoint:      endpoint,
		Model:         model,
		APIKeyID:      requestAPIKeyID(c),
		GatewayUserID: trustedGatewayUserID(c),
		SessionID:     promptConversationSessionSignal(c),
	}
	if c != nil {
		in.ClientIP = c.ClientIP()
		in.InternalHelper = passiveInternalRequestAuthorized(c) || c.GetBool("prompt_intelligence_internal")
		if v, ok := c.Get(newAPIPolicyMetaContextKey); ok {
			if policy, valid := v.(verifiedNewAPIPolicyContext); valid && policy.MetaVerified {
				in.VerifiedUserID = policy.Identity.UserID
			}
		}
	}
	in.SessionHash = promptConversationLockFallbackSessionHash(c)
	if len(rawBody) == 0 {
		return in
	}
	envelope := promptfilter.BuildEnvelope(rawBody, endpoint, model, transport, 98304)
	if len(envelope.Segments) == 0 && strings.EqualFold(gjson.GetBytes(rawBody, "type").String(), "response.create") {
		if resp := gjson.GetBytes(rawBody, "response"); resp.IsObject() {
			envelope = promptfilter.BuildEnvelope([]byte(resp.Raw), endpoint, model, transport, 98304)
		}
	}
	// Keep one complete previous user message, never the assistant/tool
	// transcript. A multipart message must stay one piece for attribution.
	var recent string
	var multipart strings.Builder
	recentCut := false
	for _, seg := range envelope.Segments {
		if seg.Trust == promptfilter.SegmentTrustServerInjected || seg.Role != "user" {
			continue
		}
		switch seg.Origin {
		case promptfilter.OriginCurrentUser:
			in.Segments = append(in.Segments, anticyber.SegmentInput{
				Origin: seg.Origin, Role: seg.Role, Text: seg.Text,
				Truncated: seg.Truncated || envelope.CurrentUserTruncated,
			})
		case promptfilter.OriginHistory:
			if !includeRecent || !seg.RecentUser || recentCut {
				continue
			}
			if seg.Truncated || len(recent)+len(seg.Text)+1 > 98304 {
				recentCut = true
				continue
			}
			if recent == "" {
				recent = seg.Text
				continue
			}
			if multipart.Len() == 0 {
				multipart.WriteString(recent)
			}
			multipart.WriteByte('\n')
			multipart.WriteString(seg.Text)
			recent = multipart.String()
		}
	}
	if recent != "" && !recentCut && !envelope.AuxiliaryTruncated && !envelope.CurrentUserTruncated {
		in.Segments = append(in.Segments, anticyber.SegmentInput{
			Origin: promptfilter.OriginHistory, Role: "user", Text: recent,
		})
	}
	return in
}

func (h *Handler) evaluateAntiCyber(c *gin.Context, rawBody []byte, endpoint, model string, transport promptfilter.Transport) anticyber.Decision {
	turn := &antiCyberTurn{rawBody: rawBody, endpoint: endpoint, model: model}
	if c != nil {
		c.Set(contextAntiCyberTurn, turn)
	}
	engine := antiCyberEngine()
	if engine == nil || !engine.Enabled() {
		return anticyber.Decision{}
	}
	turn.input = h.buildAntiCyberInput(c, rawBody, endpoint, model, transport)
	turn.built = true
	turn.input.DeviceLocked = h.antiCyberDeviceLocked(c, turn.input.APIKeyID)
	if len(turn.input.Segments) == 0 && !turn.input.DeviceLocked {
		return anticyber.Decision{}
	}
	dec := engine.Inspect(turn.input)
	if dec.Blocked {
		turn.blocked = true
		if c != nil {
			c.Set(contextAntiCyberBlocked, true)
		}
		if !dec.SoftLoop && dec.Layer != anticyber.SourceDeviceLock {
			h.lockConversationForAntiCyber(c, rawBody, endpoint, model, dec)
		}
	}
	if dec.WouldBlock {
		action := "shadow"
		if dec.SoftLoop {
			action = anticyber.ActionSoftLoop
		} else if dec.Blocked {
			action = "block"
		}
		log.Printf("[AntiCyber] action=%s layer=%s anchor=%s reason=%s category=%s cluster=%s score=%d key=%d gw=%q endpoint=%q",
			action, dec.Layer, dec.Anchor, dec.ReasonCode, dec.Category, dec.ClusterKey, dec.Score, turn.input.APIKeyID, turn.input.GatewayUserID, endpoint)
	}
	return dec
}

func antiCyberAPIError(dec anticyber.Decision) *api.APIError {
	if dec.Layer == anticyber.SourceDeviceLock {
		// Keep enforcement details in the admin plane only, on all transports.
		return api.NewAPIErrorWithDetails(api.ErrorCode(anticyber.ReasonCyberPolicyBlocked), anticyber.BlockMessageCyberPolicy, api.ErrorTypeInvalidRequest, gin.H{
			"reason_code": anticyber.ReasonCyberPolicyBlocked, "retry": "stop", "strike_eligible": false,
		})
	}
	msg := dec.Message
	if msg == "" {
		msg = anticyber.BlockMessageCyberPolicy
	}
	errType := api.ErrorTypeInvalidRequest
	if dec.StatusCode == http.StatusTooManyRequests {
		errType = api.ErrorTypeRateLimit
	}
	return api.NewAPIErrorWithDetails(api.ErrorCode(dec.ReasonCode), msg, errType, gin.H{
		"reason_code":     dec.ReasonCode,
		"layer":           dec.Layer,
		"anchor":          dec.Anchor,
		"category":        dec.Category,
		"cluster_key":     dec.ClusterKey,
		"retry":           "stop",
		"strike_eligible": false,
	})
}

func writeAntiCyberHeaders(c *gin.Context, dec anticyber.Decision) {
	c.Header("X-Should-Retry", "false")
	if dec.StatusCode == http.StatusTooManyRequests && dec.RetryAfterSeconds > 0 {
		c.Header("Retry-After", strconv.Itoa(dec.RetryAfterSeconds))
	}
}

func (h *Handler) inspectAntiCyberOpenAI(c *gin.Context, rawBody []byte, endpoint, model string) bool {
	dec := h.evaluateAntiCyber(c, rawBody, endpoint, model, promptfilter.TransportHTTP)
	if !dec.Blocked {
		return false
	}
	if dec.SoftLoop {
		turn := antiCyberTurnForContext(c)
		var in anticyber.RequestInput
		if turn != nil {
			in = turn.input
		}
		writeAntiCyberSoftLoopOpenAI(h, c, rawBody, endpoint, model, in, CurrentAntiCyberConfig())
		return true
	}
	writeAntiCyberHeaders(c, dec)
	api.SendErrorWithStatus(c, antiCyberAPIError(dec), dec.StatusCode)
	return true
}

func (h *Handler) inspectAntiCyberAnthropic(c *gin.Context, rawBody []byte, endpoint, model string) bool {
	dec := h.evaluateAntiCyber(c, rawBody, endpoint, model, promptfilter.TransportHTTP)
	if !dec.Blocked {
		return false
	}
	if dec.SoftLoop {
		turn := antiCyberTurnForContext(c)
		var in anticyber.RequestInput
		if turn != nil {
			in = turn.input
		}
		writeAntiCyberSoftLoopAnthropic(h, c, rawBody, endpoint, model, in, CurrentAntiCyberConfig())
		return true
	}
	writeAntiCyberHeaders(c, dec)
	failure := antiCyberAPIError(dec)
	c.JSON(dec.StatusCode, gin.H{"type": "error", "error": gin.H{
		"type": string(failure.Type), "code": failure.Code, "message": failure.Message, "details": failure.Details,
	}})
	return true
}

func (h *Handler) inspectAntiCyberWebSocket(c *gin.Context, conn *websocket.Conn, rawBody []byte, endpoint, model string) (bool, error) {
	dec := h.evaluateAntiCyber(c, rawBody, endpoint, model, promptfilter.TransportWebSocket)
	if !dec.Blocked {
		return false, nil
	}
	if dec.SoftLoop {
		turn := antiCyberTurnForContext(c)
		var in anticyber.RequestInput
		if turn != nil {
			in = turn.input
		}
		return true, writeAntiCyberSoftLoopWebSocket(h, c, conn, rawBody, endpoint, model, in, CurrentAntiCyberConfig())
	}
	retryAfter := 0
	if dec.StatusCode == http.StatusTooManyRequests {
		retryAfter = dec.RetryAfterSeconds
	}
	err := writeAuditedResponsesWSErrorWithStatus(c, conn, antiCyberAPIError(dec), dec.StatusCode, retryAfter)
	if err == nil {
		err = newResponsesWSCloseError(websocket.ClosePolicyViolation, "cyber policy blocked", nil)
	}
	return true, err
}

func (h *Handler) recordAntiCyberLockRetry(c *gin.Context, key string) (bool, int) {
	if h == nil || key == "" || c == nil {
		return false, 0
	}
	if passiveInternalRequestAuthorized(c) || c.GetBool("prompt_intelligence_internal") {
		return false, 0
	}
	engine := antiCyberEngine()
	if engine == nil {
		return false, 0
	}
	cfg := engine.Config()
	if !cfg.RepeatBackoffEnabled || cfg.SoftLoop200Active() || cfg.EffectiveProtectionLevel() == anticyber.ProtectionLight {
		return false, 0
	}
	h.antiCyberRetryOnce.Do(func() {
		h.antiCyberRetries = anticyber.NewRetryTracker()
	})
	backoff, secs := h.antiCyberRetries.Record(key)
	if backoff {
		engine.NoteRepeatBackoff()
	}
	return backoff, secs
}

func finishAntiCyberTurn(c *gin.Context) {
	turn := antiCyberTurnForContext(c)
	if turn == nil || !turn.built || turn.blocked || c == nil || c.Writer == nil {
		return
	}
	status := c.Writer.Status()
	if status < 200 || status >= 300 || len(c.Errors) != 0 {
		return
	}
	if promptSafetyDiagnostic(c) != nil || publicUpstreamPolicyAPIError(c, "") != nil {
		return
	}
	if len(turn.input.Segments) > 0 {
		antiCyberEngine().ObserveDelivery(turn.input, status)
	}
}

func (h *Handler) observeAntiCyberUpstream(c *gin.Context, endpoint, model, errorCode string) anticyber.ObserveResult {
	engine := antiCyberEngine()
	if engine == nil || c == nil || !engine.Enabled() {
		return anticyber.ObserveResult{}
	}
	if c.GetBool(contextAntiCyberObserved) {
		return anticyber.ObserveResult{Accepted: true}
	}
	c.Set(contextAntiCyberObserved, true)
	source := anticyber.SourceUpstreamCyber
	category := "upstream_cyber"
	switch strings.ToLower(strings.TrimSpace(errorCode)) {
	case "bio_policy":
		source, category = anticyber.SourceUpstreamBio, "bio_policy"
	case "invalid_prompt":
		source, category = anticyber.SourceUpstreamSafety, "upstream_invalid_prompt"
	}
	turn := antiCyberTurnForContext(c)
	var input anticyber.RequestInput
	if turn != nil && turn.built {
		input = turn.input
		// Keep the light-mode request path current-only. Only a real upstream
		// CY incident warrants re-reading this exact frame for audit evidence.
		if turn.currentOnly && source == anticyber.SourceUpstreamCyber {
			input = h.buildAntiCyberInputScoped(c, turn.rawBody, turn.endpoint, turn.model, turn.transport, true)
		}
	} else {
		body := ingressRequestBody(c, nil)
		if turn != nil && len(turn.rawBody) > 0 {
			body = turn.rawBody
		}
		if isResponsesWebSocketUpgradeRequest(c.Request) {
			if frame, ok := rawRequestBodyFromContext(c); ok && len(frame) > 0 {
				body = frame
			}
		}
		transport := promptfilter.TransportHTTP
		if isResponsesWebSocketUpgradeRequest(c.Request) {
			transport = promptfilter.TransportWebSocket
		}
		input = h.buildAntiCyberInputScoped(c, body, endpoint, model, transport, source == anticyber.SourceUpstreamCyber)
	}
	if len(input.Segments) == 0 {
		return anticyber.ObserveResult{}
	}
	res := engine.ObserveIncident(anticyber.IncidentInput{
		RequestID:      input.RequestID,
		Source:         source,
		ErrorCode:      errorCode,
		Category:       category,
		ReasonCode:     "upstream_" + strings.ToLower(errorCode),
		Endpoint:       endpoint,
		Model:          model,
		APIKeyID:       input.APIKeyID,
		GatewayUserID:  input.GatewayUserID,
		VerifiedUserID: input.VerifiedUserID,
		SessionID:      input.SessionID,
		SessionHash:    input.SessionHash,
		Segments:       input.Segments,
	})
	if res.Accepted {
		log.Printf("[AntiCyber] upstream self-learning armed source=%s evidence=%s code=%s clusters=%d key=%d",
			source, res.EvidenceOrigin, errorCode, len(res.ClusterKeys), input.APIKeyID)
	}
	if res.ActorCooled && input.GatewayUserID != "" && engine.Config().ActorCooldownActive() {
		h.persistGatewayActorCooldown(c, input.APIKeyID, input.GatewayUserID, endpoint, model, res.CooldownSecs, errorCode)
	}
	return res
}

func (h *Handler) persistGatewayActorCooldown(c *gin.Context, apiKeyID int64, gatewayUserID, endpoint, model string, cooldownSecs int, trigger string) {
	if h == nil || h.db == nil || apiKeyID <= 0 || gatewayUserID == "" || cooldownSecs <= 0 || !CurrentAntiCyberConfig().ActorCooldownActive() {
		return
	}
	subject := "gw:" + strconv.FormatInt(apiKeyID, 10) + ":" + gatewayUserID
	digest := sha256.Sum256([]byte("gateway-cyber-cooldown-v1\x00" + subject))
	reqID := ensurePromptPolicyRequestCorrelationID(c)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 3*time.Second)
	defer cancel()
	_, _, err := h.db.LockPromptConversation(ctx, database.PromptConversationLockInput{
		LockKey:       hex.EncodeToString(digest[:]),
		IdentityKind:  database.PromptConversationLockIdentityNewAPI,
		Platform:      "gateway-cyber",
		NewAPIUserID:  subject,
		GatewayUserID: gatewayUserID,
		DecisionID:    "anti-cyber-cooldown:" + reqID,
		RequestID:     reqID,
		ReasonCode:    promptUserCyberCooldownReasonCode,
		Endpoint:      endpoint,
		Model:         model,
		LockedAt:      time.Now().UTC(),
	})
	if err != nil {
		log.Printf("[AntiCyber] persist gateway actor cooldown failed: %v", err)
	}
	_ = trigger
}

func (h *Handler) lockConversationForAntiCyber(c *gin.Context, rawBody []byte, endpoint, model string, dec anticyber.Decision) {
	cfg := CurrentAntiCyberConfig()
	if h == nil || h.db == nil || c == nil || !cfg.ConversationLockEnabled || cfg.EffectiveProtectionLevel() == anticyber.ProtectionLight {
		return
	}
	if dec.ReasonCode == anticyber.ReasonActorCyberCooldown {
		if uid := trustedGatewayUserID(c); uid != "" && dec.RetryAfterSeconds > 0 && cfg.ActorCooldownActive() {
			h.persistGatewayActorCooldown(c, requestAPIKeyID(c), uid, endpoint, model, dec.RetryAfterSeconds, dec.ReasonCode)
		}
		return
	}
	if dec.Layer != "l1" && dec.ReasonCode != anticyber.ReasonConversationCyberLocked {
		return
	}
	identity, ok := promptConversationLockFallbackIdentity(c)
	if !ok {
		return
	}
	identity.GatewayUserID = trustedGatewayUserID(c)
	pfCfg := h.promptFilterConfigForRequest(c)
	policy, verified := h.verifyNewAPIPolicyContext(c, pfCfg.Advanced.NewAPI, ingressRequestBody(c, rawBody))
	if verified {
		if signedID, valid := verifiedPromptConversationLockIdentity(c, policy); valid {
			identity = signedID
			identity.GatewayUserID = trustedGatewayUserID(c)
		}
	}
	if _, failure := h.promptLockLineageKeys(c, rawBody, policy, verified, "cyber", identity.LockKey); failure != nil {
		return
	}
	reqID := ensurePromptPolicyRequestCorrelationID(c)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 3*time.Second)
	defer cancel()
	item, _, err := h.db.LockPromptConversation(ctx, database.PromptConversationLockInput{
		LockKey:            identity.LockKey,
		IdentityKind:       identity.Kind,
		Platform:           identity.Platform,
		NewAPIUserID:       identity.NewAPIUserID,
		GatewayUserID:      identity.GatewayUserID,
		SessionFingerprint: identity.SessionFingerprint,
		SessionHash:        identity.SessionHash,
		DecisionID:         "anti-cyber:" + reqID,
		RequestID:          reqID,
		ReasonCode:         dec.ReasonCode,
		Endpoint:           endpoint,
		Model:              model,
		LockedAt:           time.Now().UTC(),
	})
	if err == nil && item != nil {
		h.cachePromptConversationLock(ctx, item, 24*time.Hour)
	}
}

// A replay of an upstream lock needs only the audit identity. Do not parse
// the body or treat the lock key as evidence for a new quarantine.
func recordLockedConversationRejection(c *gin.Context, item *database.PromptConversationLock, endpoint, model string, status int) {
	engine := antiCyberEngine()
	if c == nil || engine == nil || !engine.Enabled() {
		return
	}
	engine.RecordConversationLockRejection(anticyber.RequestInput{
		APIKeyID: requestAPIKeyID(c), GatewayUserID: trustedGatewayUserID(c),
		Endpoint: endpoint, Model: model,
	}, lockedConversationClusterKey(item), status)
}

func lockedConversationClusterKey(item *database.PromptConversationLock) string {
	if item == nil {
		return ""
	}
	if item.LockKey != "" {
		return "lock:" + item.LockKey[:min(len(item.LockKey), 24)]
	}
	return "lock:" + item.ReasonCode
}

func (h *Handler) writeLockedConversationSoftLoopHTTP(c *gin.Context, rawBody []byte, endpoint, model string, item *database.PromptConversationLock) bool {
	cfg := CurrentAntiCyberConfig()
	if !cfg.SoftLoop200Active() || c == nil {
		return false
	}
	rawBody = ingressRequestBody(c, rawBody)
	in := h.buildAntiCyberInput(c, rawBody, endpoint, model, promptfilter.TransportHTTP)
	if turn := antiCyberTurnForContext(c); turn != nil {
		turn.blocked = true
	}
	c.Set(contextAntiCyberBlocked, true)
	antiCyberEngine().RecordConversationLockSoftLoop(in, lockedConversationClusterKey(item))
	if requestUsesAnthropicErrorEnvelope(c) || strings.HasSuffix(strings.TrimRight(endpoint, "/"), "/messages") {
		writeAntiCyberSoftLoopAnthropic(h, c, rawBody, endpoint, model, in, cfg)
	} else {
		writeAntiCyberSoftLoopOpenAI(h, c, rawBody, endpoint, model, in, cfg)
	}
	return true
}

func (h *Handler) writeLockedConversationSoftLoopWS(c *gin.Context, conn *websocket.Conn, rawBody []byte, endpoint, model string, item *database.PromptConversationLock) (bool, error) {
	cfg := CurrentAntiCyberConfig()
	if !cfg.SoftLoop200Active() || c == nil {
		return false, nil
	}
	in := h.buildAntiCyberInput(c, rawBody, endpoint, model, promptfilter.TransportWebSocket)
	if turn := antiCyberTurnForContext(c); turn != nil {
		turn.blocked = true
	}
	c.Set(contextAntiCyberBlocked, true)
	antiCyberEngine().RecordConversationLockSoftLoop(in, lockedConversationClusterKey(item))
	return true, writeAntiCyberSoftLoopWebSocket(h, c, conn, rawBody, endpoint, model, in, cfg)
}
