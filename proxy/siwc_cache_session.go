package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Root and leaf have separate UUID namespaces within the caller's grant.
// Token rotation and transport selection do not change either identifier.
func siwcScopedWireIDs(accountID int64, credentialOwner, owner, session, thread string) (string, string) {
	scoped := func(domain, value string) string {
		tuple, _ := json.Marshal([6]any{"siwc-wire-session-v2", accountID, credentialOwner, owner, domain, value})
		return uuid.NewSHA1(uuid.NameSpaceOID, tuple).String()
	}
	root := scoped("session", session)
	if thread == "" || thread == session {
		return root, root
	}
	return root, scoped("thread", thread)
}

func siwcUpstreamSessionID(ctx context.Context) string {
	if unknown := siwcUnknownSessionFrom(ctx); unknown != nil && unknown.SessionID != "" {
		return unknown.SessionID
	}
	route := siwcHTTPRouteFrom(ctx)
	if route == nil || route.Key == "" {
		return ""
	}
	id, _ := route.wireIDs()
	return id
}

func siwcCacheSessionIDPrefix(sessionID string) string {
	if len(sessionID) < 8 || !validSessionGraphUUID(sessionID) {
		return ""
	}
	return strings.ToLower(sessionID[:8])
}

// Common identity for one physical POST or Upgrade. Only POST carries an
// inference representation and negotiates an SSE response.
func siwcSessionHeaders(ctx context.Context, token, userAgent string) http.Header {
	headers := http.Header{
		"Authorization":       {"Bearer " + token},
		"User-Agent":          {userAgent},
		"X-Client-Request-Id": {uuid.NewString()},
	}
	if route := siwcHTTPRouteFrom(ctx); route != nil && route.Key != "" {
		if id, thread := route.wireIDs(); id != "" {
			if thread == "" {
				thread = id
			}
			headers.Set("Session-Id", id)
			headers.Set("Thread-Id", thread)
		}
	}
	applySIWCUnknownSessionHeaders(ctx, headers)
	return headers
}

func validSIWCSessionHeader(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

// Match the identity carriers already used for selection, including original
// Chat metadata and per-frame WS metadata. Never use a changing idempotency or
// request ID as a conversation ID, or copy arbitrary incoming headers.
func resolveSIWCClientSession(c *gin.Context, body []byte) (string, string) {
	return resolveSIWCClientSessionFromSignals(c, readSIWCSessionGraphViews(c, body).client)
}

func resolveSIWCClientSessionFromSignals(c *gin.Context, signals codexSessionGraphSignals) (string, string) {
	if c == nil || c.Request == nil {
		return "", ""
	}
	if signals.malformed {
		return "", ""
	}
	session, conflict := oneSessionGraphValue(signals.headerSessions)
	if session == "" && !conflict {
		session, conflict = oneSessionGraphValue(signals.metadataRoots)
	}
	thread, threadConflict := oneSessionGraphValue(signals.threads)
	if conflict || threadConflict {
		return "", ""
	}
	if session == "" {
		session, conflict = oneHeaderValue(c.Request.Header, "X-Session-ID", "OpenAI-Session-ID", "Conversation-ID", "Conversation_id")
	}
	if conflict {
		return "", ""
	}
	if session == "" {
		session = thread
	}
	if !validSIWCSessionHeader(session) {
		return "", ""
	}
	if !validSIWCSessionHeader(thread) {
		thread = session
	}
	return session, thread
}

// A verified principal's cache prefix is never its conversation ID. Keep
// distinct transport threads even when two templates share a prefix.
func (route *siwcHTTPRoute) chatWireIDs() (string, string) {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("siwc-chat-cache-v1\x00"+route.chatPrefix)).String(),
		uuid.NewSHA1(uuid.NameSpaceOID, []byte("siwc-chat-thread-v1\x00"+route.chatPrefix+"\x00"+route.Key)).String()
}
