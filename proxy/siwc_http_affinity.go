package proxy

import (
	"container/list"
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
)

const (
	siwcHTTPAffinityNamespace = "siwc-http-affinity-v1"
	siwcHTTPAffinityTTL       = 24 * time.Hour
	siwcHTTPAffinityLimit     = 65536
)

// Transport choice outlives a socket. Heartbeats, pool eviction and payload
// setting changes must never turn an HTTP conversation back into WS in auto.
type siwcHTTPAffinity struct {
	mu      sync.Mutex
	entries map[string]*list.Element
	lru     list.List
	backend cache.TokenCache
}

type siwcHTTPAffinityEntry struct {
	key, reason        string
	touched, persisted time.Time
}

type siwcHTTPAffinityDiagnostic struct {
	Reason string `json:"reason"`
	Source string `json:"source"`
}

type siwcHTTPRouteKey struct{}
type siwcHTTPRoute struct {
	// Separate from the legacy raw session_id/thread_id fields in cached history.
	SessionID   string `json:"wire_session_id,omitempty"`
	ThreadID    string `json:"wire_thread_id,omitempty"`
	Key         string `json:"key"`
	Reason      string `json:"reason"`
	Model       string `json:"model"`
	Chat        bool   `json:"chat,omitempty"`
	Strict      bool   `json:"strict,omitempty"`
	NativeScope string `json:"native_scope,omitempty"`
	source      string
}

func withSIWCHTTPRoute(ctx context.Context, a *auth.Account, v *auth.SIWCCredentials, owner, session, model string) context.Context {
	if isSIWCStandaloneSearch(ctx) {
		return ctx
	}
	session = siwcTransportSession(ctx, session)
	if session == "" {
		session = NewUpstreamSessionUUID()
	}
	accountID, credentialOwner := a.ID(), v.OwnerID()
	parts, _ := json.Marshal([]any{owner, accountID, credentialOwner, session, model, siwcChatRequest(ctx)})
	route := &siwcHTTPRoute{Key: hashRiskIdentity(string(parts)), Model: model, Chat: siwcChatRequest(ctx)}
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		route.Strict = siwcThreadScope(binding.transportScopeKind)
		if route.Strict && !route.Chat && isGPT63AstraModel(model) {
			if attempt, ok := ctx.Value(nativeResponseAttemptKey{}).(nativeResponseAttempt); ok && attempt.executor == accountID {
				route.NativeScope = nativeSIWCScope(attempt.root, attempt.ownerHash, attempt.generation, a, route.Key)
			}
		}
		if binding.clientSession != "" {
			route.SessionID, route.ThreadID = siwcScopedWireIDs(accountID, credentialOwner, owner, binding.clientSession, binding.clientThread)
		}
	}
	return context.WithValue(ctx, siwcHTTPRouteKey{}, route)
}

func siwcHTTPRouteFrom(ctx context.Context) *siwcHTTPRoute {
	route, _ := ctx.Value(siwcHTTPRouteKey{}).(*siwcHTTPRoute)
	return route
}

// Only validated, owner-scoped history can carry this hint. Exact child thread
// partitions cannot inherit their parent's transport choice by replaying its ID.
func restoreSIWCHTTPRoute(ctx context.Context, metadata siwcHistoryMetadata, owner string, changed bool) {
	route, prior := siwcHTTPRouteFrom(ctx), metadata.HTTPRoute
	if changed || route == nil || prior == nil || prior.Key == "" || route.Model != prior.Model || route.Chat != prior.Chat {
		return
	}
	if (route.Strict || prior.Strict) && route.Key != prior.Key {
		return
	}
	route.Key, route.Reason, route.source = prior.Key, prior.Reason, "response_history"
	if route.SessionID == "" {
		route.SessionID, route.ThreadID = prior.SessionID, prior.ThreadID
		if route.SessionID == "" && prior.LegacySessionID != "" {
			route.SessionID, route.ThreadID = siwcScopedWireIDs(metadata.AccountID, metadata.CredentialOwner, owner, prior.LegacySessionID, prior.LegacyThreadID)
		}
	}
}

func (c *siwcHTTPAffinity) remember(ctx context.Context, key, reason string) {
	if key == "" || reason == "" {
		return
	}
	now := time.Now()
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*list.Element)
	}
	element := c.entries[key]
	if element == nil {
		for len(c.entries) >= siwcHTTPAffinityLimit {
			old := c.lru.Back()
			delete(c.entries, old.Value.(*siwcHTTPAffinityEntry).key)
			c.lru.Remove(old)
		}
		element = c.lru.PushFront(&siwcHTTPAffinityEntry{key: key, reason: reason})
		c.entries[key] = element
	}
	entry := element.Value.(*siwcHTTPAffinityEntry)
	entry.touched = now
	c.lru.MoveToFront(element)
	persist := c.backend != nil && now.Sub(entry.persisted) >= 5*time.Minute
	if persist {
		entry.persisted = now
	}
	reason = entry.reason
	c.mu.Unlock()
	if persist {
		write, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()
		raw, _ := json.Marshal(reason)
		if c.backend.SetRuntime(write, siwcHTTPAffinityNamespace, key, raw, siwcHTTPAffinityTTL) != nil {
			c.mu.Lock()
			if current := c.entries[key]; current == element {
				entry.persisted = time.Time{}
			}
			c.mu.Unlock()
		}
	}
}

func (c *siwcHTTPAffinity) lookup(ctx context.Context, key string) string {
	if key == "" {
		return ""
	}
	c.mu.Lock()
	reason := ""
	if element := c.entries[key]; element != nil {
		entry := element.Value.(*siwcHTTPAffinityEntry)
		if time.Since(entry.touched) < siwcHTTPAffinityTTL {
			reason = entry.reason
		} else {
			delete(c.entries, key)
			c.lru.Remove(element)
		}
	}
	c.mu.Unlock()
	if reason == "" && c.backend != nil {
		read, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		raw, found, err := c.backend.GetRuntime(read, siwcHTTPAffinityNamespace, key)
		cancel()
		if err == nil && found && len(raw) <= 128 {
			_ = json.Unmarshal(raw, &reason)
		}
	}
	if reason != "" {
		c.remember(ctx, key, reason)
	}
	return reason
}

func (e *siwcExecutor) applyHTTPAffinity(ctx context.Context, diag *siwcContinuationDiagnostic) bool {
	route := siwcHTTPRouteFrom(ctx)
	if route == nil {
		return false
	}
	if route.Reason == "" {
		route.Reason = e.httpAffinity.lookup(ctx, route.Key)
		route.source = "session"
	}
	if route.Reason == "" {
		return false
	}
	e.httpAffinity.remember(ctx, route.Key, route.Reason)
	diag.HTTPAffinity = &siwcHTTPAffinityDiagnostic{Reason: route.Reason, Source: route.source}
	diag.Continuation = &siwcPrefixDiagnostic{Reason: "http_session_pinned"}
	return true
}

func (e *siwcExecutor) pinHTTPFallback(ctx context.Context, diag *siwcContinuationDiagnostic, p *siwcConnection) {
	route := siwcHTTPRouteFrom(ctx)
	if route == nil || diag.Fallback == "" {
		return
	}
	route.Reason, route.source = diag.Fallback, "fallback"
	e.httpAffinity.remember(ctx, route.Key, route.Reason)
	diag.HTTPAffinity = &siwcHTTPAffinityDiagnostic{Reason: route.Reason, Source: route.source}
	if p != nil {
		var retired *siwcConnection
		e.mu.Lock()
		p.httpFallback = true
		if p.active == 0 && e.connections[p.key] == p {
			retired = e.removeLocked(p, "http_fallback")
		}
		e.mu.Unlock()
		retired.closeDetached()
	}
}
