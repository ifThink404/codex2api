package proxy

import (
	"strconv"
	"strings"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Reuse the pre-dispatch identity already used to derive cache/transport
// sessions. Do not derive another content key or bind locking to an account.
func (h *Handler) capturePromptFallbackSession(c *gin.Context, identity requestSessionIdentity, root requestRootSessionIdentity, policy verifiedNewAPIPolicyContext, status string) {
	state, captured := promptSessionIngress(c)
	if !captured || state.sessionFallbackReady {
		return
	}
	state.sessionFallbackReady = true
	cfg := h.promptFilterConfigForRequest(c)
	if state.sessionSignal != "" {
		state.sessionSource = "client"
		return
	}
	if root.conflict || state.sessionRoot.conflict {
		state.sessionReason = "identity_conflict"
		return
	}
	if (status == "verified" || status == "signed_response") && policy.MetaVerified {
		state.sessionSource, state.sessionReason = "signed_newapi", "signed_identity"
		return
	}
	// Preserve existing explicit non-Codex headers too. Cache-only requests
	// use a caller-scoped derived key below, never the bare cache key.
	if root.stable && root.sessionID != "" && root.identityCarrier != "body.prompt_cache_key" {
		state.sessionSignal, state.sessionSource = strings.Clone(root.sessionID), "client"
		return
	}
	if !cfg.Advanced.Enforcement.ConversationLockEnabled {
		state.sessionReason = "lock_disabled"
		return
	}
	if requestAPIKeyID(c) <= 0 || c.ClientIP() == "" {
		state.sessionReason = "caller_unavailable"
		return
	}
	if root.related || root.authoritative || root.forkedFromSessionID != "" || root.subagentKind != "" || root.threadSource != "" && root.threadSource != "user" {
		state.sessionReason = "related_identity_unavailable"
		return
	}
	seed, source := "", ""
	switch {
	case identity.hasDownstreamAffinity && resolveDownstreamAffinityID(c.Request.Header) != "":
		seed, source = resolveDownstreamAffinityID(c.Request.Header), "downstream_affinity"
	case root.identityCarrier == "body.prompt_cache_key" && identity.explicitUpstreamID != "":
		seed, source = identity.explicitUpstreamID, "cache_key"
	case strings.HasPrefix(identity.upstreamSeed, "content-"):
		seed, source = identity.upstreamSeed, "content_prefix"
	}
	if seed == "" || len(seed) > 512 {
		state.sessionReason = "session_seed_unavailable"
		return
	}
	// Never use a Bearer-key-wide or random per-request transport fallback.
	// API key + IP narrow shared credentials; account/agent/UA are excluded.
	material := "prompt-derived-conversation-v1\x00" + strconv.FormatInt(requestAPIKeyID(c), 10) + "\x00" + c.ClientIP() + "\x00" + source + "\x00" + seed
	state.sessionSignal = uuid.NewSHA1(uuid.NameSpaceOID, []byte(material)).String()
	state.sessionSource, state.sessionReason = "generated", source
}

func promptSessionDiagnostic(c *gin.Context) *database.PromptSessionDiagnostic {
	state, captured := promptSessionIngress(c)
	if !captured {
		return nil
	}
	source := state.sessionSource
	if source == "" && state.sessionSignal != "" {
		source = "client"
	}
	return &database.PromptSessionDiagnostic{
		ID: diagnosticIdentifier(state.sessionSignal), Source: source, Reason: state.sessionReason,
		LockEnabled: state.config.Advanced.Enforcement.ConversationLockEnabled,
		LockResult:  state.sessionLockResult,
	}
}

func recordPromptSessionLockResult(c *gin.Context, result string) {
	if state, captured := promptSessionIngress(c); captured {
		state.sessionLockResult = result
	}
}
