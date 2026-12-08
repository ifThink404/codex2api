package proxy

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
)

var errSIWCRecoverySocketGone = errors.New("recovered connection no longer available")

// Captured only for a real initial Upgrade refusal, before writing any model
// frame. The pool key includes caller, account, credential owner, session,
// model, egress and user agent. These fields never become public headers.
type siwcRejectedHandshake struct {
	executor        *siwcExecutor
	account         *auth.Account
	poolKey         string
	proxy           string
	credentialOwner string
	registration    string
	revision        int64
}

type siwcHandshakeRecoveryKey struct{}

func siwcHandshakeRecovery(ctx context.Context) *siwcRejectedHandshake {
	recovery, _ := ctx.Value(siwcHandshakeRecoveryKey{}).(*siwcRejectedHandshake)
	return recovery
}

// Return the observed refusal if the authorized socket disappeared between
// waking and acquiring its lease. This local result cannot schedule a retry.
func (r *siwcRejectedHandshake) denied() *http.Response {
	resp := &http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header), Body: http.NoBody}
	attachSIWCResponseDiagnostic(resp, "websocket", "", http.StatusForbidden).recoveryUnavailable = true
	return resp
}

type siwcRecoveryNotice struct {
	ready chan struct{}
	users int
}

func (e *siwcExecutor) notifyRecoveredSocket(key string) {
	if e.recoveryWaitCount.Load() == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if notice := e.recoveryWaiters[key]; notice != nil {
		delete(e.recoveryWaiters, key)
		close(notice.ready)
	}
}

// Listen for a 101 from normal traffic. Do not dial, rotate an identity or
// change transport to test whether an upstream refusal has gone away.
func (r *siwcRejectedHandshake) await(ctx context.Context, interval time.Duration) bool {
	e := r.executor
	ctx, cancel := context.WithTimeout(ctx, max(interval, e.edgeWSCooldown.remaining(siwcEdgeWSKey(r.account.ID(), r.proxy)))+siwcWSHandshakeTimeout)
	defer cancel()
	e.mu.Lock()
	if e.closed || ctx.Err() != nil || int(e.recoveryWaitCount.Load()) >= e.edgeWSCooldown.maxEntries {
		e.mu.Unlock()
		return false
	}
	// Publish the waiter before reading connected. A dial that has already
	// observed zero published its socket first. Any later dial takes mu and
	// sees this registration before trying to notify it.
	e.recoveryWaitCount.Add(1)
	if e.recoveryStopped == nil {
		e.recoveryStopped = make(chan struct{})
	}
	stopped := e.recoveryStopped
	var notice *siwcRecoveryNotice
	if p := e.connections[r.poolKey]; p == nil || !p.connected.Load() {
		notice = e.recoveryWaiters[r.poolKey]
		if notice == nil {
			if e.recoveryWaiters == nil {
				e.recoveryWaiters = make(map[string]*siwcRecoveryNotice)
			}
			notice = &siwcRecoveryNotice{ready: make(chan struct{})}
			e.recoveryWaiters[r.poolKey] = notice
		}
		notice.users++
	}
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		if notice != nil {
			notice.users--
			if notice.users == 0 && e.recoveryWaiters[r.poolKey] == notice {
				delete(e.recoveryWaiters, r.poolKey)
			}
		}
		e.recoveryWaitCount.Add(-1)
		e.mu.Unlock()
	}()
	if interval > 0 {
		timer := time.NewTimer(interval)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-stopped:
			return false
		case <-timer.C:
		}
	}
	if notice != nil {
		select {
		case <-ctx.Done():
			return false
		case <-stopped:
			return false
		case <-notice.ready:
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.connections[r.poolKey]
	return ctx.Err() == nil && !e.closed && p != nil && p.connected.Load()
}

// One public handler owns this state for one logical request. prepare runs
// after the original response body and admission were released. It parks the
// parent slot before waiting and transfers a new reservation only on success.
type siwcRecoveredRetry struct {
	route     *siwcRejectedHandshake
	account   *auth.Account
	proxy     string
	guard     auth.SessionAffinityGuard
	active    bool
	priorMode string
}

func (s *siwcRecoveredRetry) prepare(h *Handler, c *gin.Context, resp *http.Response, account *auth.Account, proxy string, guard auth.SessionAffinityGuard, apiKeyID int64, exclusions *retryAccountExclusions, filter auth.AccountFilter, policy auth.DispatchPolicy, used *int, limit int) bool {
	parked := h.store.ParkReservation(account)
	info := SIWCResponseDiagnostic(resp)
	if info == nil || info.recovery == nil || info.recovery.account != account || !retryBudgetAvailable(*used, limit) || forbiddenRetryDisabled(http.StatusForbidden) {
		return false
	}
	route := info.recovery
	ctx := c.Request.Context()
	h.ReleaseAPIKeyScopeConcurrency(c)
	if !route.await(ctx, time.Duration(h.store.GetRetryIntervalMS())*time.Millisecond) || forbiddenRetryDisabled(http.StatusForbidden) || ctx.Err() != nil {
		return false
	}
	// Revalidate model, API key, group, account health and capacity. The
	// original reservation was released before the wait; never select a sibling.
	capacityCtx, cancel := context.WithTimeout(ctx, time.Duration(currentRuntimeSettings().SIWCTransportQueueTimeoutSeconds)*time.Second)
	defer cancel()
	resumed := parked.ResumeWhenAvailable(capacityCtx, apiKeyID, exclusions.ForSelection(), filter, policy, selectionTraceForRequest(c))
	if resumed == nil {
		return false
	}
	if ctx.Err() != nil || forbiddenRetryDisabled(http.StatusForbidden) {
		h.store.Release(resumed)
		return false
	}
	s.route, s.account, s.proxy, s.guard = route, resumed, proxy, guard
	*used++
	return true
}

func (s *siwcRecoveredRetry) take(c *gin.Context) (*auth.Account, string, auth.SessionAffinityGuard) {
	if s.account == nil && !s.active {
		return nil, "", auth.SessionAffinityGuard{}
	}
	account, route := s.account, s.route
	ctx := c.Request.Context()
	if s.active {
		ctx = context.WithValue(ctx, codexRequiredRouteKey{}, s.priorMode)
	}
	if account != nil {
		s.priorMode = requiredCodexRoute(ctx)
		ctx = context.WithValue(ctx, codexRequiredRouteKey{}, "siwc")
	}
	s.active, s.account, s.route = account != nil, nil, nil
	c.Request = c.Request.WithContext(context.WithValue(ctx, siwcHandshakeRecoveryKey{}, route))
	return account, s.proxy, s.guard
}

func (s *siwcRecoveredRetry) release(h *Handler, c *gin.Context) {
	if s.account != nil {
		h.store.Release(s.account)
		s.account = nil
	}
	if s.active {
		s.take(c) // The downstream WebSocket may start another turn on this context.
	}
}
