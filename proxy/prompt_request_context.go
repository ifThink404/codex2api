package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const promptRequestSecurityContextKey = "prompt_filter_request_security_context"
const promptPolicyRequestCorrelationContextKey = "prompt_policy_request_correlation_id"

// promptRequestSecurityContext owns request-local prompt security state. It is
// deliberately separate from the verified NewAPI identity keys because an HTTP
// request has one body/config snapshot while a WebSocket connection can carry
// multiple logical request frames under one verified connection identity.
type promptRequestSecurityContext struct {
	preparedGuard        *promptfilter.PreparedGuard
	learning             *promptRuleLearningEvidence
	configOwner          *Handler
	config               promptfilter.Config
	configReady          bool
	sessionReady         bool
	sessionSignal        string
	sessionRoot          requestRootSessionIdentity
	sessionFallbackReady bool
	sessionSource        string
	sessionReason        string
	sessionLockResult    string
	digestBody           []byte
	digest               [sha256.Size]byte
	digestHex            string
	digestReady          bool
	digestComputations   uint8
}

func promptRequestSecurityState(c *gin.Context) *promptRequestSecurityContext {
	if c == nil {
		return nil
	}
	if value, ok := c.Get(promptRequestSecurityContextKey); ok {
		if state, valid := value.(*promptRequestSecurityContext); valid && state != nil {
			return state
		}
	}
	state := &promptRequestSecurityContext{}
	c.Set(promptRequestSecurityContextKey, state)
	return state
}

// resetPromptRequestSecurityFrame starts a fresh per-frame config/digest scope.
// The verified NewAPI identity remains connection-scoped, while the WebSocket
// turn boundary first refreshes/revokes its API-key binding. This keeps policy
// changes hot without letting a removed tenant or expired secret survive on an
// old connection.
func resetPromptRequestSecurityFrame(c *gin.Context) {
	if c != nil {
		clearAccountSessionObservationContext(c)
		c.Set(promptRequestSecurityContextKey, &promptRequestSecurityContext{})
		// A WebSocket connection carries multiple logical requests. Never let a
		// prior turn's upstream CYB decision leak into the next turn.
		c.Set(newAPIUpstreamCyberDecisionContextKey, nil)
		c.Set(upstreamPromptSafetyContextKey, nil)
	}
}

func (h *Handler) promptFilterConfigForRequest(c *gin.Context) promptfilter.Config {
	if h == nil || h.store == nil {
		return promptfilter.DefaultConfig()
	}
	state := promptRequestSecurityState(c)
	if state == nil {
		return h.store.GetPromptFilterConfigSnapshot()
	}
	if state.configReady && state.configOwner == h {
		return state.config
	}
	state.config = h.store.GetPromptFilterConfigSnapshot()
	// Signed NewAPI identity is available only through an explicit API-key
	// binding. Ignore any retired persisted enablement value.
	state.config.Advanced.NewAPI.Enabled = false
	if binding, bound := h.resolvePromptFilterNewAPIBinding(c); bound {
		state.config.Advanced.NewAPI.Enabled = binding.Enabled
		if binding.Enabled {
			switch binding.PromptFilterScope {
			case database.PromptFilterScopeLocalOnly:
				// Keep the deterministic local GuardPipeline, session correlation,
				// audit evidence and risk profiling, but remove the synchronous
				// remote model hop for this API key.
				state.config.Review.Enabled = false
			case database.PromptFilterScopeOff:
				// This explicit admin-side API-key exception disables Prompt checks
				// only. NewAPI signature verification remains enabled above and API
				// key authentication is enforced before this request-local snapshot.
				state.config.Enabled = false
			}
		}
	}
	state.configOwner = h
	state.configReady = true
	return state.config
}

// capturePromptRequestIngress preserves session identity through the shared
// ingress metadata capture even when local checks and audit logs are disabled.
// Only signed verification or enabled local evidence handling retains the
// original body by reference. Callers must treat that buffer as immutable.
func (h *Handler) capturePromptRequestIngress(c *gin.Context, body []byte) {
	if c == nil {
		return
	}
	ensurePromptPolicyRequestCorrelationID(c)
	captureUsageRequestIngress(c, body)
	if h == nil || h.store == nil {
		return
	}
	cfg := h.promptFilterConfigForRequest(c)
	needsSignedBody := cfg.Advanced.NewAPI.Enabled && strings.TrimSpace(c.GetHeader("X-NewAPI-Signature")) != ""
	needsLocalEvidenceBody := cfg.Enabled && cfg.Advanced.Enforcement.ConversationLockEnabled
	if !needsSignedBody && !needsLocalEvidenceBody {
		return
	}
	setIngressRequestBodyIfAbsent(c, body)
}

// Called once per ingress/frame, from the metadata read shared with diagnostic
// correlation (which runs even when log persistence is disabled). No body scan,
// body hash, DB access, signature verification or model call is added here.
func capturePromptSessionIngress(c *gin.Context, headers http.Header, metadata sessionGraphBodyMetadata, signals codexSessionGraphSignals) {
	state := promptRequestSecurityState(c)
	if state == nil {
		return
	}
	frameOwnsIdentity := metadata.frame && c.Request != nil && isResponsesWebSocketUpgradeRequest(c.Request) && (metadata.client.Exists() || metadata.nested.Exists())
	var root requestRootSessionIdentity
	if frameOwnsIdentity {
		// Upgrade headers describe the connection, not this response.create.
		root = resolveRequestRootSessionIdentityFromSignals(nil, nil, collectCodexSessionGraphMetadata(nil, metadata), CurrentRuntimeSettings().CodexForkAccountFallbackEnabled)
	} else {
		root = resolveRequestRootSessionIdentityFromSignals(headers, nil, signals, CurrentRuntimeSettings().CodexForkAccountFallbackEnabled)
	}
	signal := ""
	if !frameOwnsIdentity {
		signal = promptSessionID(c)
		if signal == "" {
			for _, name := range [...]string{"x-codex-window-id", "x-codex-installation-id"} {
				if value := strings.TrimSpace(metadata.client.Get(name).String()); value != "" {
					signal = value
					break
				}
			}
		}
		if signal == "" {
			for _, name := range [...]string{"X-Codex-Window-Id", "X-Codex-Installation-Id", "Thread-Id"} {
				if value := strings.TrimSpace(headers.Get(name)); value != "" {
					signal = value
					break
				}
			}
		}
	}
	// An opaque window may be shared by multiple threads or change within one
	// conversation. Keep locks on the validated root, never on that window ID.
	if (root.opaqueWindow || root.relaxedThreadRoot) && root.nativeRoot && root.stable && !root.conflict && !root.classificationConflicted() {
		signal = root.sessionID
	} else if signal == "" && root.stable && !root.conflict && (root.identityCarrier == "session_graph" || root.userSessionOnly) {
		signal = root.sessionID
	}
	// gjson values may alias a large metadata string. Clone only the selected
	// identity/lineage values, never keep that JSON or a conversation reference.
	rootSignal := signal == root.sessionID
	root.sessionID, root.fingerprint = strings.Clone(root.sessionID), strings.Clone(root.fingerprint)
	root.threadSource, root.requestKind = strings.Clone(root.threadSource), strings.Clone(root.requestKind)
	root.subagentKind, root.forkedFromSessionID = strings.Clone(root.subagentKind), strings.Clone(root.forkedFromSessionID)
	if rootSignal {
		state.sessionSignal = root.sessionID
	} else {
		state.sessionSignal = strings.Clone(signal)
	}
	state.sessionRoot, state.sessionReady = root, true
}

func promptSessionIngress(c *gin.Context) (*promptRequestSecurityContext, bool) {
	if c == nil {
		return nil, false
	}
	value, _ := c.Get(promptRequestSecurityContextKey)
	state, ok := value.(*promptRequestSecurityContext)
	return state, ok && state != nil && state.sessionReady
}

func ensurePromptPolicyRequestCorrelationID(c *gin.Context) string {
	if c == nil {
		return ""
	}
	if raw, exists := c.Get(promptPolicyRequestCorrelationContextKey); exists {
		if value, ok := raw.(string); ok && strings.TrimSpace(value) != "" {
			return value
		}
	}
	value := uuid.NewString()
	c.Set(promptPolicyRequestCorrelationContextKey, value)
	return value
}

func resetPromptPolicyRequestCorrelationID(c *gin.Context) string {
	if c == nil {
		return ""
	}
	value := uuid.NewString()
	c.Set(promptPolicyRequestCorrelationContextKey, value)
	return value
}

func sameRequestBodyBuffer(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	if len(left) == 0 {
		return true
	}
	return &left[0] == &right[0]
}

func promptRequestBodyDigest(c *gin.Context, body []byte) ([sha256.Size]byte, string) {
	state := promptRequestSecurityState(c)
	if state != nil && state.digestReady && sameRequestBodyBuffer(state.digestBody, body) {
		return state.digest, state.digestHex
	}
	digest := sha256.Sum256(body)
	digestHex := hex.EncodeToString(digest[:])
	if state != nil {
		state.digestBody = body
		state.digest = digest
		state.digestHex = digestHex
		state.digestReady = true
		state.digestComputations++
	}
	return digest, digestHex
}

func promptRequestDigestComputationCount(c *gin.Context) int {
	state := promptRequestSecurityState(c)
	if state == nil {
		return 0
	}
	return int(state.digestComputations)
}
