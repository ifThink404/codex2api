package proxy

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

const backgroundRootAccountWaitTimeout = 60 * time.Second

func requiresBackgroundRootAccount(source string) bool {
	source = strings.TrimSpace(source)
	return source != "" && !strings.EqualFold(source, "user")
}

func (handler *Handler) waitForBackgroundRootAccount(requestContext *gin.Context, identity requestSessionIdentity, bodies ...[]byte) *api.APIError {
	routing := identity.accountRouting()
	if failure := accountRoutingAdmissionError(routing); failure != nil {
		usageRequestDiagnosticState(requestContext).RootAccountWait = routing.String()
		return failure
	}
	if apiRelaySessionExempt(requestContext) && routing == accountRoutingIndependent {
		usageRequestDiagnosticState(requestContext).RootAccountWait = "api_relay_exempt"
		return nil
	}
	if blocked := handler.sessionBlacklistError(requestContext); blocked != nil {
		return blocked
	}
	if routing == accountRoutingIndependent {
		return nil
	}
	state := usageRequestDiagnosticState(requestContext)
	deadline := state.StartedAt.Add(backgroundRootAccountWaitTimeout)
	status, policy := handler.cachedNewAPIPolicyAuditState(requestContext)
	if (status == "verified" || status == "signed_response") && policy.MetaVerified && policy.Meta.RootAccountWaitMillis != nil {
		remaining := min(max(*policy.Meta.RootAccountWaitMillis, 0), backgroundRootAccountWaitTimeout.Milliseconds())
		if sharedDeadline := state.StartedAt.Add(time.Duration(remaining) * time.Millisecond); sharedDeadline.Before(deadline) {
			deadline = sharedDeadline
		}
	}
	waitContext, cancelWait := context.WithDeadline(requestContext.Request.Context(), deadline)
	defer cancelWait()
	started := time.Now()
	defer func() { state.RootAccountWaitMillis = time.Since(started).Milliseconds() }()
	key := sessionAffinityKey(identity.affinityID, requestAPIKeyID(requestContext))
	rootHash := hashRiskIdentity(key)
	diagnostic := &database.RootBindingWaitDiagnostic{RootScopeHash: rootHash, ObservedAccountID: state.RootAccountID, ObservedLookup: state.RootAccountLookup, Persistent: "not_checked", Relaxed: CurrentRuntimeSettings().CodexForkAccountFallbackEnabled}
	if state.Resolved != nil {
		diagnostic.ObservedScopeHash = state.Resolved.AffinityKeyHash
	}
	state.RootBindingWait = diagnostic
	// The previous preflight may have read a different (related) key, or an
	// expired hint. Only the exact admission lookup may report a current owner.
	state.RootAccountID, state.RootAccountLookup = 0, "missing"
	defer func() {
		diagnostic.Result = state.RootAccountWait
		if state.RootAccountWait == "timeout" || state.RootAccountWait == "unavailable" || state.RootAccountWait == "canceled" {
			diagnostic.LocalAccountID, diagnostic.LocalBinding = handler.store.RootBindingDiagnostic(key, time.Now())
		}
	}()
	if handler.db != nil {
		entry, found, err := handler.readSessionContinuity(requestContext.Request.Context(), rootHash)
		if err != nil {
			diagnostic.Persistent, state.RootAccountLookup, state.RootAccountWait = "error", "unavailable", "unavailable"
			return sessionContinuityError("ownership_unavailable")
		}
		diagnostic.Persistent = "missing"
		if found {
			diagnostic.Persistent = "found"
			state.RootAccountWait = "found"
			if entry.Record.FailoverCount > 0 {
				state.RootAccountWait = "persistent_failover_owner"
			}
			recordUsageRootAccount(requestContext, entry.Record.AccountID, true)
			return handler.waitForBackgroundActiveWindow(waitContext, requestContext, key, entry.Record.AccountID, &entry.Record, bodies...)
		}
	}
	accountID, waitErr := handler.store.WaitForRootAccount(waitContext, key)
	if waitErr == nil {
		state.RootAccountWait = "found"
		recordUsageRootAccount(requestContext, accountID, true)
		return handler.waitForBackgroundActiveWindow(waitContext, requestContext, key, accountID, nil, bodies...)
	}
	state.RootAccountWait = "timeout"
	if requestContext.Request.Context().Err() != nil {
		state.RootAccountWait = "canceled"
		return api.NewAPIError(api.ErrCodeInvalidRequest, "Background request was canceled while waiting for its main conversation.", api.ErrorTypeInvalidRequest)
	}
	if !errors.Is(waitErr, context.DeadlineExceeded) {
		state.RootAccountWait = "unavailable"
		return api.NewAPIError(api.ErrCodeBackgroundRootUnavailable, "主会话绑定暂不可用或等待请求过多，请稍后再试。未选择其他账号。", api.ErrorTypeInvalidRequest)
	}
	return api.NewAPIError(api.ErrCodeRootAccountWaitTimeout, "Main conversation account was not bound within the 60-second wait limit. Background request stopped.", api.ErrorTypeInvalidRequest)
}

func (handler *Handler) waitForBackgroundActiveWindow(ctx context.Context, request *gin.Context, rootKey string, accountID int64, expected *database.SessionContinuityRecord, bodies ...[]byte) *api.APIError {
	diagnostic := &database.BackgroundWindowWaitDiagnostic{Result: "waiting", AccountID: accountID, WaitingFor: "ownership_validation", RootScopeHash: hashRiskIdentity(rootKey)}
	if expected != nil {
		diagnostic.Generation = expected.FailoverCount
		diagnostic.OwnerLastSeen, diagnostic.OwnerLastCompleted = expected.LastSeen, expected.LastCompleted
	}
	usageRequestDiagnosticState(request).BackgroundWindowWait = diagnostic
	started := time.Now()
	if deadline, ok := ctx.Deadline(); ok {
		diagnostic.DeadlineAt = deadline.UTC()
		diagnostic.BudgetRemainingMs = max(time.Until(deadline).Milliseconds(), 0)
	}
	diagnostic.InitialWindow = handler.store.RootAccountWindowDiagnostic(rootKey, accountID, started)
	defer func() {
		diagnostic.DurationMs = time.Since(started).Milliseconds()
		diagnostic.FinalWindow = handler.store.RootAccountWindowDiagnostic(rootKey, diagnostic.AccountID, time.Now())
		diagnostic.GrantState = "not_required"
		if grant := windowGrantForRequest(request); grant != nil {
			diagnostic.GrantState = "pending"
			if grant.Grant.Confirmed {
				diagnostic.GrantState = "confirmed"
			}
		}
		if diagnostic.Reason == "" && diagnostic.Result != "waiting" && diagnostic.Result != "ready" {
			diagnostic.Reason = diagnostic.WaitingFor + "_" + diagnostic.Result
		}
	}()
	if ctx.Err() != nil {
		diagnostic.Reason = "shared_wait_budget_exhausted"
		if request.Request.Context().Err() != nil {
			diagnostic.Reason = "request_canceled"
			diagnostic.Result = "canceled"
			return api.NewAPIError(api.ErrCodeInvalidRequest, "Background request was canceled while waiting for its main conversation window.", api.ErrorTypeInvalidRequest)
		}
		diagnostic.Result = "timeout"
		return api.NewAPIError(api.ErrCodeRootAccountWaitTimeout, "主会话账号已找到，但等待其有效窗口超时。后台请求未执行，请先恢复主会话请求。", api.ErrorTypeInvalidRequest)
	}
	entry, persisted, err := handler.readSessionContinuity(ctx, hashRiskIdentity(rootKey))
	if err != nil {
		diagnostic.Result = "ownership_unavailable"
		return sessionContinuityError("ownership_unavailable")
	}
	if expected != nil && (!persisted || entry.Record.AccountID != expected.AccountID || entry.Record.FailoverCount != expected.FailoverCount) {
		diagnostic.Result = "owner_changed"
		return api.NewAPIError(api.ErrCodeBackgroundRootUnavailable, "等待期间主会话账号或换号代次已变化，后台请求已停止，请重新发起请求。", api.ErrorTypeInvalidRequest)
	}
	// Prompt Guard may intentionally omit its ingress snapshot. The endpoint
	// still owns the current body: forward it instead of validating nil as JSON.
	// Keep an existing immutable ingress snapshot authoritative when present.
	var currentBody []byte
	if len(bodies) > 0 {
		currentBody = bodies[0]
	}
	body := ingressRequestBody(request, currentBody)
	if persisted {
		accountID = entry.Record.AccountID
		diagnostic.AccountID, diagnostic.Generation = accountID, entry.Record.FailoverCount
		diagnostic.OwnerLastSeen, diagnostic.OwnerLastCompleted = entry.Record.LastSeen, entry.Record.LastCompleted
		if entry.Record.FailoverCount > 0 {
			// Migrated-context validation needs the same outbound epoch that the
			// later account-match check uses. Initialize it from the verified
			// owner, but never replace an existing conflicting request snapshot.
			key := hashRiskIdentity(rootKey)
			epoch := outboundEpochFromContext(request.Request.Context())
			if epoch == nil {
				handler.attachSessionOutboundEpoch(request, key, entry.Record)
			} else if epoch.key != key || epoch.record.AccountID != entry.Record.AccountID || epoch.record.FailoverCount != entry.Record.FailoverCount || epoch.record.OutboundWindowReset != entry.Record.OutboundWindowReset {
				diagnostic.Result = "owner_changed"
				diagnostic.Reason = "outbound_epoch_mismatch"
				return sessionContinuityError("owner_conflict")
			}
			if failure := handler.validateMigratedSessionContext(request, body, entry.Record, rootKey); failure != nil {
				diagnostic.Result = "context_unavailable"
				return failure
			}
			if live, active := handler.store.LiveSessionAccountID(rootKey, time.Now()); active && live != accountID {
				handler.store.UnbindSessionAffinity(rootKey, live)
			}
		}
	}
	if handler.store.FindByID(accountID) == nil {
		diagnostic.Result = "account_unavailable"
		return api.NewAPIError(api.ErrCodeBackgroundRootUnavailable, "主会话绑定账号不存在，后台请求已停止，未选择其他账号。", api.ErrorTypeInvalidRequest)
	}
	recordUsageRootAccount(request, accountID, true)
	diagnostic.WaitingFor = "grant_confirmation"
	if failure := handler.waitForBackgroundWindowGrant(ctx, request); failure != nil {
		diagnostic.Result = "grant_unavailable"
		return failure
	}
	diagnostic.WaitingFor = "account_window"
	if err := handler.store.WaitForRootAccountWindow(ctx, rootKey, accountID); err != nil {
		switch {
		case request.Request.Context().Err() != nil:
			diagnostic.Result = "canceled"
			return api.NewAPIError(api.ErrCodeInvalidRequest, "Background request was canceled while waiting for its main conversation window.", api.ErrorTypeInvalidRequest)
		case errors.Is(err, context.DeadlineExceeded):
			diagnostic.Result = "timeout"
			return api.NewAPIError(api.ErrCodeRootAccountWaitTimeout, "主会话账号已找到，但等待其有效窗口超时。后台请求未执行，请先恢复主会话请求。", api.ErrorTypeInvalidRequest)
		case errors.Is(err, auth.ErrRootAccountOwnerChanged):
			diagnostic.Result = "owner_changed"
		default:
			diagnostic.Result = "unavailable"
		}
		return api.NewAPIError(api.ErrCodeBackgroundRootUnavailable, "等待期间主会话账号归属已变化或窗口暂不可用，后台请求已停止，未选择其他账号。", api.ErrorTypeInvalidRequest)
	}
	diagnostic.WaitingFor = "account_match_validation"
	if failure := handler.prepareBackgroundAccountMatch(request, rootKey, body); failure != nil {
		diagnostic.Result = "validation_failed"
		return failure
	}
	match := backgroundAccountMatchFromContext(request.Request.Context())
	if match.accountID != accountID || match.generation != diagnostic.Generation || persisted && !match.persisted {
		diagnostic.Result = "owner_changed"
		match.diagnostic.Result = "owner_changed"
		return api.NewAPIError(api.ErrCodeBackgroundRootUnavailable, "等待期间主会话账号或换号代次已变化，后台请求已停止，请重新发起请求。", api.ErrorTypeInvalidRequest)
	}
	diagnostic.Result = "ready"
	diagnostic.WaitingFor = "none"
	return nil
}
