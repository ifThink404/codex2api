package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
)

type siwcUnknownSessionKey struct{}
type siwcUnknownRequestState struct {
	mu          sync.Mutex
	rounds      int
	assignments map[string]*siwcUnknownSessionIdentity
}
type siwcUnknownSessionIdentity struct {
	database.SIWCUnknownSession
	Result string `json:"result"`
}

func siwcUnknownSessionFrom(ctx context.Context) *siwcUnknownSessionIdentity {
	if ctx == nil {
		return nil
	}
	id, _ := ctx.Value(siwcUnknownSessionKey{}).(*siwcUnknownSessionIdentity)
	return id
}

func siwcUnknownRequestEligible(b *siwcRequestBinding) bool {
	return b != nil && b.supplementedSession
}

func (e *siwcExecutor) withUnknownSession(ctx context.Context, a *auth.Account, fullHistory bool, credentials ...string) (context.Context, error) {
	b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if !siwcUnknownRequestEligible(b) || isSIWCStandaloneSearch(ctx) {
		return ctx, nil
	}
	if probe, _ := ctx.Value(siwcAccountTestKey{}).(bool); probe {
		return ctx, nil
	}
	pool, plusShared := siwcSharedCacheSessionPool(ctx, siwcHTTPRouteFrom(ctx))
	state := b.unknownSessionState.Load()
	if state == nil {
		cfg := currentRuntimeSettings()
		if !cfg.SIWCUnknownSessionEnabled {
			return ctx, nil
		}
		candidate := &siwcUnknownRequestState{rounds: cfg.SIWCUnknownSessionRounds, assignments: make(map[string]*siwcUnknownSessionIdentity)}
		b.unknownSessionState.CompareAndSwap(nil, candidate)
		state = b.unknownSessionState.Load()
	}
	// An opaque live continuation needs its existing socket. Never rename it
	// into a fresh batch when there is no full context with which to reconnect.
	if !fullHistory {
		return context.WithValue(ctx, siwcUnknownSessionKey{}, &siwcUnknownSessionIdentity{Result: "skipped_live_context_only"}), nil
	}
	var scope, assignmentKey, credential string
	if plusShared {
		// Converge supplemented requests across the shared-cache group pool for
		// this caller and model so new conversations also reuse one warmed upstream
		// prefix batch. Credential stays empty so DB rotation depends only on
		// round_limit, never on which pooled account served the request.
		model := ""
		if route := siwcHTTPRouteFrom(ctx); route != nil {
			model = route.Model
		}
		scope = codexIdentityDigest(siwcPlusSharedUnknownSessionDomain+pool, sharedCacheSessionMergedOwner(b.owner), model)
		assignmentKey = scope
	} else {
		registration, _, _, _ := a.SIWCConfig()
		if lease := auth.SIWCAgentFromContext(ctx); lease != nil {
			registration = lease.RegistrationID
		}
		if registration == "" {
			return ctx, siwcUnknownSessionError(errors.New("selected child identity is unavailable"))
		}
		// Only the outbound session is shared at child level. Caller ownership,
		// history, cache keys and admission remain separately scoped. Independent
		// full inputs may reuse an idle socket within the same caller/grant/egress
		// batch, after clearing the preceding logical continuation state.
		// The minimal identity uses a fresh namespace after the old metadata/state
		// injection format, so a rolling upgrade does not share incompatible batches.
		scope = codexIdentityDigest("siwc-unknown-session-v2", strconv.FormatInt(a.ID(), 10), registration)
		if len(credentials) > 0 {
			credential = credentials[0]
		}
		assignmentKey = scope + ":" + credential
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	id := state.assignments[assignmentKey]
	if id == nil {
		if e.nextUnknownSession == nil {
			return ctx, siwcUnknownSessionError(errors.New("session identity storage is unavailable"))
		}
		allocateCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		var assigned database.SIWCUnknownSession
		var err error
		if plusShared {
			assigned, err = e.nextUnknownSession(allocateCtx, scope, max(state.rounds, plusSharedUnknownSessionRounds))
		} else {
			assigned, err = e.nextUnknownSession(allocateCtx, scope, state.rounds, credential)
		}
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ctx, ctx.Err()
			}
			return ctx, siwcUnknownSessionError(err)
		}
		assigned.TurnState = "" // Ignore legacy allocators; no opaque state is carried.
		id = &siwcUnknownSessionIdentity{SIWCUnknownSession: assigned, Result: "applied"}
		state.assignments[assignmentKey] = id
	}
	if route := siwcHTTPRouteFrom(ctx); route != nil {
		route.SessionID, route.ThreadID = id.SessionID, id.SessionID
	}
	return context.WithValue(ctx, siwcUnknownSessionKey{}, id), nil
}

func siwcUnknownSessionError(cause error) error {
	return &Error{HTTPStatus: http.StatusServiceUnavailable, Type: ErrorTypeServerError, Code: "upstream_session_identity_unavailable", Message: "暂时无法分配出站会话标识，请稍后重试", Cause: cause}
}

// Match ordinary SW requests: no device, window, turn metadata or Turn-State.
// Cache key isolation is still enforced by the ordinary account adapter.
func applySIWCUnknownSessionFields(ctx context.Context, root map[string]json.RawMessage) {
	id := siwcUnknownSessionFrom(ctx)
	if id == nil || id.SessionID == "" {
		return
	}
	// An explicit null or blank is a caller-selected reset, including
	// after the Chat translator has removed that field.
	if b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); b != nil && b.promptKeyProvided && b.cacheSeed == "" {
		return
	}
	if key := gjson.ParseBytes(root["prompt_cache_key"]); !key.Exists() || key.Type == gjson.Null || key.Type == gjson.String && key.String() == "" {
		root["prompt_cache_key"], _ = json.Marshal(id.SessionID)
	}
}

func applySIWCUnknownSessionHeaders(ctx context.Context, headers http.Header) {
	id := siwcUnknownSessionFrom(ctx)
	if id == nil || id.SessionID == "" {
		return
	}
	headers.Set("Session-Id", id.SessionID)
	headers.Set("Thread-Id", id.SessionID)
}
