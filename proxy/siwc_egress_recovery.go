package proxy

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/codex2api/auth"
)

type siwcConnectAttemptKey struct{}

// Scoped to one agent execution. This deliberately covers all physical
// RoundTrips inside it (stale keep-alive, handshake, refresh and fallback).
type siwcConnectAttempt struct {
	health            *auth.SIWCConnectionHealth
	reachedConnection atomic.Bool
	preConnectTimeout atomic.Bool
	preConnectFault   atomic.Bool
}

func siwcConnectAttemptFrom(ctx context.Context) *siwcConnectAttempt {
	a, _ := ctx.Value(siwcConnectAttemptKey{}).(*siwcConnectAttempt)
	return a
}

func (a *siwcConnectAttempt) acquired(reused bool, wait, tls time.Duration) {
	if a == nil {
		return
	}
	a.reachedConnection.Store(true)
	a.health.Observe(time.Now(), reused, wait, tls, "")
}

func (a *siwcConnectAttempt) timeout(phase string, wait time.Duration) {
	if a == nil || a.reachedConnection.Load() {
		return
	}
	switch phase {
	case "dial", "tcp_connect", "proxy_connect", "tls_handshake":
		a.preConnectTimeout.Store(true)
		a.health.Observe(time.Now(), false, wait, 0, phase)
	}
}

// Only a typed TCP failure from a measured acquisition can be used for
// recovery. A text match, DNS failure, TLS verification error, EOF or a
// failed write on established connections cannot prove the request unsent.
func siwcPreconnectFault(err error) string {
	var op *net.OpError
	if !errors.As(err, &op) || op == nil || (op.Net != "tcp" && op.Net != "tcp4" && op.Net != "tcp6") || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return ""
	}
	switch {
	case errors.Is(op, syscall.ECONNRESET):
		return "connection_reset"
	case errors.Is(op, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(op, syscall.EPIPE):
		return "broken_pipe"
	}
	return ""
}

func (a *siwcConnectAttempt) networkFault(phase string, wait time.Duration, err error) string {
	if a == nil || a.reachedConnection.Load() {
		return ""
	}
	switch phase {
	case "dial", "tcp_connect", "proxy_connect", "tls_handshake":
		if failure := siwcPreconnectFault(err); failure != "" {
			a.preConnectFault.Store(true)
			a.health.Observe(time.Now(), false, wait, 0, "connection_error")
			return failure
		}
	}
	return ""
}

func (a *siwcConnectAttempt) failedBeforeConnect(err error) bool {
	return a != nil && !a.reachedConnection.Load() &&
		((a.preConnectTimeout.Load() && errors.Is(err, errSIWCTransportQueueTimeout)) ||
			(a.preConnectFault.Load() && siwcPreconnectFault(err) != ""))
}

func markSIWCModelWrite(ctx context.Context) {
	if a := siwcConnectAttemptFrom(ctx); a != nil {
		a.reachedConnection.Store(true)
	}
	if b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); b != nil {
		b.modelWriteStarted.Store(true)
	}
}

func (e *siwcExecutor) retrySIWCConnect(ctx context.Context, a *auth.Account, lease *auth.SIWCAgentLease, attempt *siwcConnectAttempt, resp *http.Response, err error, proxy string, body []byte, incoming *siwcInboundEnvelope) bool {
	if resp != nil || err == nil || lease == nil || proxy == "" || !attempt.failedBeforeConnect(err) ||
		ctx.Err() != nil || TransportReplayBlocked(UpstreamTransportObserver(ctx).TransportError(err)) {
		return false
	}
	// A failed dial is not an inference/auth failure of the selected grant.
	lease.IgnoreHealthOutcome()
	if e.store == nil || e.store.GetMaxRetries() <= 0 || !auth.SIWCCapacitySpillover(ctx) || siwcHandshakeRecovery(ctx) != nil || isSIWCStandaloneSearch(ctx) || a == nil || a.SessionAccountFailoverReason() != "" {
		return false
	}
	if _, pinned := auth.SIWCAgentProxyRoutesFromContext(ctx); pinned {
		return false
	}
	if incoming.value(body, "previous_response_id") != "" || incoming.value(body, "conversation") != "" || bytes.Contains(body, []byte("encrypted_")) || bytes.Contains(body, []byte("\\u")) && len(encryptedHistoryItems(inputArrayItems(body))) != 0 {
		return false
	}
	if b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); b != nil {
		if b.modelWriteStarted.Load() || !b.egressRetried.CompareAndSwap(false, true) {
			return false
		}
	}
	return true
}

// Rebuild credentials, cache scope, headers and wire data from the original
// caller input for each registration. Never reuse another grant's wire body.
func (e *siwcExecutor) runSIWCAgent(ctx context.Context, a *auth.Account, lease *auth.SIWCAgentLease, body []byte, parentProxy, owner, session string, incoming *siwcInboundEnvelope) (context.Context, *auth.SIWCAgentLease, *http.Response, error) {
	base := ctx
	excluded := ""
	var firstErr error
	for {
		ctx = base
		if lease != nil {
			ctx = auth.WithSIWCAgentLease(ctx, lease)
		}
		proxy := parentProxy
		var attempt *siwcConnectAttempt
		if e.store != nil && a != nil {
			parent := parentProxy
			if !e.store.ModelProxyEnabled() {
				parent = e.store.ResolveProxyForAccount(a)
			}
			routes := e.store.ResolveSIWCAgentProxyRoutes(ctx, a, parent)
			routes.ModelUsesNormal = !modelProxyDisabled.Load()
			ctx = auth.WithSIWCAgentProxyRoutes(ctx, routes)
			var routeErr error
			proxy, routeErr = routes.ModelURL()
			if firstErr != nil && (routeErr != nil || proxy == "" || proxy == excluded) {
				lease.IgnoreHealthOutcome()
				return ctx, lease, nil, firstErr
			}
			if routeErr != nil {
				return ctx, lease, nil, &Error{HTTPStatus: http.StatusServiceUnavailable, Type: ErrorTypeServerError, Code: "upstream_proxy_unavailable", Message: "当前执行资源的出口不可用，请稍后重试或联系管理员", Cause: routeErr}
			}
			if proxy != "" {
				attempt = &siwcConnectAttempt{health: e.store.SIWCModelConnectionHealth(proxy)}
				ctx = context.WithValue(ctx, siwcConnectAttemptKey{}, attempt)
			}
			e.store.ObserveSIWCProxyUse(ctx)
		}
		if lease != nil {
			if admission, ok := ctx.Value(siwcAdmissionKey{}).(siwcAdmissionContext); ok {
				selection := lease.SIWCAgentSelection
				selection.Label = ""
				admission.audit.agent.Store(&selection)
				admission.audit.phase.Store("credentials")
			}
		}
		resp, err := e.executeWithTokenRetry(ctx, a, body, proxy, owner, session, incoming)
		if firstErr != nil && resp == nil && err != nil && attempt.failedBeforeConnect(err) {
			lease.IgnoreHealthOutcome()
			if attempt.preConnectFault.Load() && !TransportReplayBlocked(err) && ctx.Err() == nil {
				// Both exits failed before sending. Do not let a general or
				// catch-all transport policy restart this two-exit attempt.
				err = &Error{HTTPStatus: http.StatusServiceUnavailable, Type: ErrorTypeServerError, Code: "upstream_connection_error", Message: "上游连接暂时不可用，请稍后重试", Cause: err}
			}
		}
		if firstErr != nil || !e.retrySIWCConnect(base, a, lease, attempt, resp, err, proxy, body, incoming) {
			return ctx, lease, resp, err
		}
		// Keep the parent/conversation gate; a second child slot is never
		// held concurrently and this attempt may not queue or use direct.
		lease.Close()
		next, acquireErr := e.store.AcquireSIWCAlternate(base, a, lease, proxy, owner, session, incoming.value(body, "model"), siwcWSIdleTimeout())
		if acquireErr != nil || next == nil {
			return ctx, lease, nil, err
		}
		firstErr, excluded, lease = err, proxy, next
		incoming = readSIWCInboundEnvelope(base, body)
	}
}
