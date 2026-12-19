package proxy

import (
	"context"
	"strings"

	"github.com/gin-gonic/gin"
)

// Account/agent affinity follows the root. A socket's latest-response state
// belongs to one exact thread and must not be replaced by siblings. This local
// partition grants no routing authority and never changes upstream cache keys.
func resolveSIWCTransportSession(c *gin.Context, identity requestSessionIdentity, body []byte) (string, string) {
	views := readSIWCSessionGraphViews(c, body)
	return resolveSIWCTransportSessionFromSignals(c, identity, body, views.transport, views.root)
}

func resolveSIWCTransportSessionFromSignals(c *gin.Context, identity requestSessionIdentity, body []byte, signals, rootSignals codexSessionGraphSignals) (string, string) {
	root := identity.affinityID
	if c == nil || c.Request == nil {
		return root, "unbound"
	}
	leaf, conflict := oneSessionGraphValue(signals.threads)
	window, windowConflict := resolveSessionGraphWindow(signals.windows)
	if leaf == "" {
		leaf = window
	} else if window != "" && leaf != window {
		conflict = true
	}
	fallback, _ := c.Request.Context().Value(codexSessionIdentityFallbackKey{}).(codexSessionIdentityFallback)
	child := identity.relatedToRoot || signals.subagent || len(signals.parents)+len(signals.forkedFrom) > 0
	if leaf == "" && !conflict && !windowConflict && !fallback.conflict && fallback.thread != "" && (!child || fallback.thread != fallback.root) {
		leaf = fallback.thread
	}
	if leaf == "" && !child && !conflict && !windowConflict {
		// A standalone Session-Id can identify an exact conversation, but a
		// parent's Session-Id alone cannot identify an unnamed child.
		values := append(append([]string(nil), signals.headerSessions...), signals.metadataRoots...)
		leaf, conflict = oneSessionGraphValue(values)
	}
	if !signals.malformed && !conflict && !windowConflict && leaf != "" && len(leaf) <= 256 && !strings.ContainsAny(leaf, "\r\n\x00") {
		// Account affinity may be a shared root or cache key. Metadata often
		// repeats the child in both session_id and thread_id: equality between
		// those fields is not evidence that this leaf owns the root's socket.
		// Explicit main threads are strict too, so replaying another thread's
		// previous_response_id restores history without borrowing its lease.
		if leaf == root {
			return root, "thread"
		}
		return "siwc-thread:" + hashRiskIdentity(root+"\x00"+leaf), "thread"
	}
	if child || signals.malformed || conflict || windowConflict || leaf != "" || fallback.conflict {
		// Missing/conflicting child identity cannot claim the parent's socket.
		// Pool limits and normal unreused-connection eviction still apply.
		return "siwc-isolated:" + NewUpstreamSessionUUID(), "isolated_request"
	}
	if root == "" {
		return "", "unbound"
	}
	// Cache affinity selects an account and may reuse an idle socket. It is
	// not evidence of one ordered conversation: SDK users routinely share a
	// template's cache key across independent complete-input requests.
	carrier := identity.identityCarrier
	if carrier == "" {
		carrier = resolveRequestRootSessionIdentityFromSignals(c.Request.Header, body, rootSignals).identityCarrier
	}
	// hasDownstreamAffinity also becomes true for resolved cache-only roots;
	// only an actual dedicated downstream header is a stronger identity here.
	if carrier == "body.prompt_cache_key" && resolveDownstreamAffinityID(c.Request.Header) == "" {
		return root, "cache_affinity"
	}
	if !identity.stableIdentity && !identity.hasDownstreamAffinity && identity.explicitUpstreamID == "" && strings.HasPrefix(identity.upstreamSeed, "content-") {
		// Matching prompt prefixes permit opportunistic idle reuse, but do not
		// justify queuing independent SDK requests behind a busy connection.
		// Explicit previous_response_id still takes priority in acquire().
		return root, "heuristic"
	}
	return root, "session"
}

func siwcTransportSession(ctx context.Context, session string) string {
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil && binding.transportSession != "" {
		return binding.transportSession
	}
	return session
}

func siwcThreadScope(kind string) bool {
	return kind == "thread" || kind == "isolated_request"
}

func siwcOpportunisticScope(kind string) bool {
	return kind == "heuristic" || kind == "cache_affinity"
}
