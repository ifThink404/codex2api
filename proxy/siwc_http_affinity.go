package proxy

import (
	"container/list"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/google/uuid"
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

type siwcPromptEpochKey struct{}

func siwcPromptEpoch(owner string, generation uint64, executor *auth.Account) string {
	return codexIdentityDigest("sw-prompt-epoch-v1", owner, strconv.FormatUint(generation, 10), turnStateAccountHash(executor))
}

type siwcHTTPRouteKey struct{}
type siwcHTTPRoute struct {
	PromptOwnerV1                                   string `json:"prompt_owner_v1,omitempty"`
	trackReplayPrompt, implicitPrompt, hintsBlocked bool
	chatPrefix, sharedChatPromptSeed                string
	// Separate from the legacy raw session_id/thread_id fields in cached history.
	SessionID string `json:"wire_session_id,omitempty"`
	ThreadID  string `json:"wire_thread_id,omitempty"`
	// SharedSessionID/SharedThreadID carry the account-independent Plus fallback
	// identity when no explicit client session or history continuation applies.
	SharedSessionID string `json:"shared_session_id,omitempty"`
	SharedThreadID  string `json:"shared_thread_id,omitempty"`
	SharedPool      string `json:"shared_pool,omitempty"`
	sharedOwner     string
	cacheBatchID    string // Outbound Session-Id hint only. Never persisted.
	PlusShared      bool   `json:"plus_shared,omitempty"`
	Key             string `json:"key"`
	// TaskScope scopes in-process sub-agent task plaintext recovery to
	// (API owner, credential owner, exact thread, model) without the account
	// dimension, so a session drifting across pooled accounts can still recover
	// its own verified task copies. Never crosses API keys or tenants.
	TaskScope       string `json:"-"`
	Reason          string `json:"reason"`
	Model           string `json:"model"`
	Chat            bool   `json:"chat,omitempty"`
	Strict          bool   `json:"strict,omitempty"`
	NativeScope     string `json:"native_scope,omitempty"`
	PromptEpochV1   string `json:"prompt_epoch_v1,omitempty"`
	RootOnly        bool   `json:"root_only,omitempty"`
	PromptKeyV1     string `json:"prompt_key_v1,omitempty"`
	inheritPrompt   bool
	source          string
}

func (route *siwcHTTPRoute) wireIDs() (string, string) {
	if route == nil {
		return "", ""
	}
	if route.SessionID != "" {
		if route.cacheBatchID != "" && route.ThreadID != "" {
			return route.cacheBatchID, route.ThreadID
		}
		return route.SessionID, route.ThreadID
	}
	if route.chatPrefix != "" {
		return route.chatWireIDs()
	}
	if route.SharedSessionID != "" {
		return route.SharedSessionID, route.SharedThreadID
	}
	if route.Key == "" {
		return "", ""
	}
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("siwc-cache-session-v1\x00"+route.Key)).String(), ""
}

func (route *siwcHTTPRoute) restoreWireIDs(metadata siwcHistoryMetadata, owner string, prior *siwcCachedHTTPRoute) {
	sameSharedPool := route.PlusShared && prior.PlusShared && route.SharedPool == prior.SharedPool
	if !route.PlusShared || sameSharedPool {
		route.SessionID, route.ThreadID = prior.SessionID, prior.ThreadID
	}
	if route.SessionID == "" && sameSharedPool {
		route.SessionID, route.ThreadID = prior.SharedSessionID, prior.SharedThreadID
	}
	if route.SessionID == "" && prior.LegacySessionID != "" {
		if route.PlusShared {
			route.SessionID, route.ThreadID = siwcSharedWireIDs(route.SharedPool, route.sharedCacheOwner(owner), prior.LegacySessionID, prior.LegacyThreadID)
		} else {
			route.SessionID, route.ThreadID = siwcScopedWireIDs(metadata.AccountID, metadata.CredentialOwner, owner, prior.LegacySessionID, prior.LegacyThreadID)
		}
	}
}

func (route *siwcHTTPRoute) sharedCacheOwner(owner string) string {
	if route != nil && route.sharedOwner != "" {
		return route.sharedOwner
	}
	return sharedCacheSessionMergedOwner(owner)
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
	taskParts, _ := json.Marshal([]any{"task-scope-v1", owner, credentialOwner, session, model, siwcChatRequest(ctx)})
	route := &siwcHTTPRoute{Key: hashRiskIdentity(string(parts)), TaskScope: hashRiskIdentity(string(taskParts)), Model: model, Chat: siwcChatRequest(ctx)}
	if token, _ := ctx.Value(transportOwnerContextKey{}).(string); token != "" {
		route.PromptOwnerV1 = hashRiskIdentity("siwc-prompt-owner-v1\x00" + token)
	}
	pool, plusShared := siwcSharedCacheSessionPoolFromContext(ctx)
	if !plusShared {
		pool, plusShared = sharedCacheSessionAccountPool(ctx, nil, a)
	}
	if plusShared {
		route.PlusShared = true
		route.SharedPool = pool
		route.sharedOwner = sharedCacheSessionMergedOwner(owner)
		route.SharedSessionID, route.SharedThreadID = siwcSharedWireIDs(pool, route.sharedOwner, session, "")
	}
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		route.Strict = siwcThreadScope(binding.transportScopeKind)
		route.RootOnly = binding.transportScopeKind == "thread" && binding.transportSession == binding.clientSession &&
			binding.clientSession != "" && (binding.clientThread == "" || binding.clientThread == binding.clientSession)
		if route.Strict && !route.Chat && isGPT63AstraModel(model) {
			if attempt, ok := ctx.Value(nativeResponseAttemptKey{}).(nativeResponseAttempt); ok && attempt.executor == accountID {
				route.NativeScope = nativeSIWCScope(attempt.root, attempt.ownerHash, attempt.generation, a, route.Key)
				if route.RootOnly {
					route.PromptEpochV1 = siwcPromptEpoch(attempt.ownerHash, attempt.generation, a)
				}
			}
		}
		if binding.clientSession != "" {
			if plusShared {
				route.SessionID, route.ThreadID = siwcSharedWireIDs(pool, route.sharedOwner, binding.clientSession, binding.clientThread)
			} else {
				route.SessionID, route.ThreadID = siwcScopedWireIDs(accountID, credentialOwner, owner, binding.clientSession, binding.clientThread)
			}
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
	if route == nil || prior == nil || prior.Key == "" {
		return
	}
	sameEnvelope := route.Model == prior.Model && route.Chat == prior.Chat
	if changed {
		if route.PlusShared && prior.PlusShared && route.SharedPool == prior.SharedPool && !route.Strict && !prior.Strict && route.SessionID == "" {
			route.restoreWireIDs(metadata, owner, prior)
		}
		return
	}
	if !sameEnvelope && !route.PlusShared {
		return
	}
	epoch, _ := ctx.Value(siwcPromptEpochKey{}).(string)
	sameScope := route.NativeScope == prior.NativeScope
	if !prior.Strict && prior.PromptEpochV1 != "" {
		sameScope = sameScope && prior.PromptEpochV1 == epoch
	}
	canInherit := sameEnvelope && route.PlusShared == prior.PlusShared && route.SharedPool == prior.SharedPool && route.inheritPrompt && route.PromptOwnerV1 == prior.PromptOwnerV1 && metadata.Items != nil && !siwcAgentChanged(ctx) &&
		owner != "" && owner != "anon" && !strings.HasPrefix(owner, "anonymous") && validScopedPromptKey(prior.PromptKeyV1)
	if (route.Strict || prior.Strict) && route.Key != prior.Key {
		// An authenticated SDK continuation may omit the original root
		// header. Only inherit the already scoped digest from its exact
		// response. The new transport partition and session stay independent.
		binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
		admittedRoot := prior.Strict && prior.NativeScope != "" && route.NativeScope == "" && isGPT63AstraModel(route.Model) &&
			binding != nil && binding.rootlessContinuation && epoch != "" && prior.PromptEpochV1 == epoch && !route.hintsBlocked
		if canInherit && (sameScope || admittedRoot) && prior.RootOnly && !route.Strict && route.SessionID == "" && route.ThreadID == "" &&
			binding != nil && binding.owner == owner && binding.clientSession == "" && binding.clientThread == "" &&
			(binding.transportScopeKind == "heuristic" || binding.transportScopeKind == "session") &&
			(strings.HasPrefix(owner, "key:") || strings.HasPrefix(owner, "credential:")) {
			route.PromptKeyV1, route.PromptEpochV1 = prior.PromptKeyV1, prior.PromptEpochV1
		}
		return
	}
	// Only a scoped cache digest may follow verified history. Never use it
	// to choose a route or to transfer a live socket between threads.
	if canInherit && sameScope &&
		(route.SessionID == "" || route.SessionID == prior.SessionID) &&
		(route.ThreadID == "" || route.ThreadID == prior.ThreadID) {
		route.PromptKeyV1 = prior.PromptKeyV1
		if !route.Strict {
			route.PromptEpochV1 = prior.PromptEpochV1
		}
	}
	if sameEnvelope {
		route.Key, route.Reason, route.source = prior.Key, prior.Reason, "response_history"
	}
	if route.SessionID == "" {
		route.restoreWireIDs(metadata, owner, prior)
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
