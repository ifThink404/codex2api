package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

func siwcAgentChanged(ctx context.Context) bool {
	l := auth.SIWCAgentFromContext(ctx)
	return l != nil && l.Changed
}

func siwcAgentAdmissionError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	failure := &Error{HTTPStatus: 503, Type: ErrorTypeServerError, Code: "siwc_agent_unavailable", Message: "暂无可用的 SIWC 智能体，请稍后重试", Cause: err}
	switch {
	case errors.Is(err, auth.ErrSIWCUsageLimited):
		failure.HTTPStatus, failure.Type, failure.Code, failure.Message = 429, ErrorTypeRateLimitError, "subscription_sharing_usage_limit_exceeded", "SIWC 额度已暂停，请在额度重置后重试"
	case errors.Is(err, auth.ErrSIWCAgentBusy):
		failure.Code, failure.Message = "session_capacity_busy", "会话绑定的执行资源繁忙，请稍后重试"
	case errors.Is(err, auth.ErrRequestInterval):
		failure.Code, failure.Message = "request_interval_exhausted", "暂无可接收新请求的 SIWC 智能体，请稍后重试"
	}
	return failure
}

func (e *siwcExecutor) execute(ctx context.Context, a *auth.Account, body []byte, proxy, owner, session string) (*http.Response, error) {
	return e.executeWithEnvelope(ctx, a, body, proxy, owner, session, readSIWCInboundEnvelope(ctx, body))
}

func (e *siwcExecutor) executeWithEnvelope(ctx context.Context, a *auth.Account, body []byte, proxy, owner, session string, incoming *siwcInboundEnvelope) (*http.Response, error) {
	trigger := incoming != nil && incoming.compaction
	if incoming == nil {
		if responseParserFor(ctx) {
			trigger = siwcHasCompactionTrigger(gjson.Get(borrowedJSONString(body), "input"))
		} else {
			trigger = siwcHasCompactionTrigger(gjson.GetBytes(body, "input"))
		}
	}
	if trigger {
		body = normalizeCompactionTriggerFinal(body, false)
		incoming = nil
		ctx = context.WithValue(ctx, siwcCompactionRequestKey{}, true)
	}
	ctx = auth.WithSIWCRequestProxy(ctx, proxy)
	ctx, releaseAdmission, admissionErr := e.acquireAdmissionWithEnvelope(ctx, a, owner, session, body, incoming)
	if admissionErr != nil {
		return nil, admissionErr
	}
	transferred := false
	defer func() {
		if !transferred {
			releaseAdmission()
		}
	}()
	lease, _ := ctx.Value(siwcClaimedAgentKey{}).(*auth.SIWCAgentLease)
	if lease == nil && e.store != nil && a != nil {
		var err error
		if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil && e.store.SchedulerEngine() == "indexed" {
			ctx = auth.WithSIWCImmediateAdmission(ctx)
		}
		lease, err = e.store.AcquireSIWCAgent(ctx, a, owner, session, incoming.value(body, "previous_response_id"), incoming.value(body, "model"), siwcWSIdleTimeout())
		if err != nil {
			return nil, siwcAgentAdmissionError(ctx, err)
		}
	}
	if recovery := siwcHandshakeRecovery(ctx); recovery != nil {
		registration := ""
		if lease != nil {
			registration = lease.RegistrationID
		}
		if registration != recovery.registration {
			lease.IgnoreHealthOutcome()
			lease.Close()
			return recovery.denied(), nil
		}
	}
	if lease != nil {
		ctx = auth.WithSIWCAgentLease(ctx, lease)
		if admission, ok := ctx.Value(siwcAdmissionKey{}).(siwcAdmissionContext); ok {
			selection := lease.SIWCAgentSelection
			selection.Label = ""
			admission.audit.agent.Store(&selection)
			admission.audit.phase.Store("credentials")
		}
	}
	if e.store != nil && a != nil {
		parentProxy := proxy
		if !e.store.ModelProxyEnabled() {
			parentProxy = e.store.ResolveProxyForAccount(a)
		}
		routes := e.store.ResolveSIWCAgentProxyRoutes(ctx, a, parentProxy)
		routes.ModelUsesNormal = !modelProxyDisabled.Load()
		ctx = auth.WithSIWCAgentProxyRoutes(ctx, routes)
		var routeErr error
		proxy, routeErr = routes.ModelURL()
		if routeErr != nil {
			lease.Close()
			return nil, &Error{HTTPStatus: http.StatusServiceUnavailable, Type: ErrorTypeServerError, Code: "upstream_proxy_unavailable", Message: "当前执行资源的出口不可用，请稍后重试或联系管理员", Cause: routeErr}
		}
	}
	if e.store != nil {
		e.store.ObserveSIWCProxyUse(ctx)
	}
	resp, err := e.executeWithTokenRetry(ctx, a, body, proxy, owner, session, incoming)
	if resp != nil {
		if _, local := resp.Body.(*swTaskLocalBody); local {
			lease.IgnoreHealthOutcome()
			lease.Close()
			return resp, err
		}
	}
	if err != nil || resp == nil {
		if status, data, ok := continuousRetryHTTPErrorDetails(err); ok && (status == http.StatusForbidden || isHardStopUpstreamPolicy(data)) {
			e.observeAgentFailure(ctx, a, gjson.GetBytes(data, "error.code").String(), status, data)
		}
		lease.Close()
		return resp, err
	}
	if lease != nil {
		req := resp.Request
		if req == nil {
			req = &http.Request{}
		}
		resp.Request = req.WithContext(auth.WithSIWCAgentLease(req.Context(), lease))
	}
	// The dial already verified the retained body. Preserve the terminal 403
	// and exclude it from child health without a second inspection or refresh.
	if resp.StatusCode >= 400 {
		if info := SIWCResponseDiagnostic(resp); info != nil && (info.edgeWASMWSRejection || info.recoveryUnavailable) {
			lease.IgnoreHealthOutcome()
		} else {
			// Bounded inspection, retaining the original body for logging and policy.
			data, _ := io.ReadAll(io.LimitReader(resp.Body, upstreamErrorBodyReadMaxBytes))
			resp.Body.Close()
			resp.Body = io.NopCloser(bytes.NewReader(data))
			if scope := accountNeutralFailure(resp.StatusCode, data, resp, ""); scope == "edge_challenge" || scope == "unusual_activity" {
				lease.IgnoreHealthOutcome()
			} else {
				e.observeAgentFailure(ctx, a, gjson.GetBytes(data, "error.code").String(), resp.StatusCode, data)
			}
		}
	}
	resp.Body = &siwcAgentBody{ReadCloser: resp.Body, lease: lease, releaseAdmission: releaseAdmission}
	transferred = true
	return resp, nil
}

type siwcAgentBody struct {
	io.ReadCloser
	lease            *auth.SIWCAgentLease
	releaseAdmission func()
}

func (b *siwcAgentBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.lease.Close()
		if b.releaseAdmission != nil {
			b.releaseAdmission()
		}
	}
	return n, err
}
func (b *siwcAgentBody) Close() error {
	err := b.ReadCloser.Close()
	b.lease.Close()
	if b.releaseAdmission != nil {
		b.releaseAdmission()
	}
	return err
}

func (e *siwcExecutor) observeAgentEvent(ctx context.Context, a *auth.Account, data []byte, kind string) {
	if kind == "response.output_text.delta" || kind == "response.reasoning_summary_text.delta" || kind == "response.function_call_arguments.delta" {
		auth.SIWCAgentFromContext(ctx).FirstContent()
	}
	if kind == "response.incomplete" && isHardStopUpstreamPolicy(data) {
		auth.SIWCAgentFromContext(ctx).IgnoreHealthOutcome()
	}
	if kind == "error" || kind == "response.failed" {
		code := firstGJSONString(data, "error.code", "response.error.code", "response.status_details.error.code")
		e.observeAgentFailure(ctx, a, code, classifyResponseFailedOutcome(data).logStatusCode, data)
	}
}
func (e *siwcExecutor) observeAgentFailure(ctx context.Context, a *auth.Account, code string, status int, payload ...[]byte) {
	var data []byte
	if len(payload) > 0 {
		data = payload[0]
	}
	if isHardStopUpstreamPolicy(data) || accountNeutralFailure(status, data, nil, "") != "" {
		auth.SIWCAgentFromContext(ctx).IgnoreHealthOutcome()
		return
	}
	requestCodexAccessDeniedRefresh(e.store, a, status, data)
	if auth.SIWCAgentFromContext(ctx).CredentialFailure(code, status) {
		return
	}
	// Health protection suppresses cooldown, not this per-agent recovery cap.
	if transientForbidden(status, data) && !isExplicitUpstreamSafetyPolicy(data) && code != "subscription_sharing_user_not_eligible" && code != "subscription_sharing_usage_limit_exceeded" {
		auth.SIWCAgentFromContext(ctx).WarmupAfterForbidden()
	}
	if e.store == nil || a == nil {
		return
	}
	// Without an authoritative app-specific scope, do not rotate identities
	// through a shared quota/eligibility denial. The credit toggle cannot skip it.
	switch code {
	case "subscription_sharing_user_not_eligible":
		e.store.MarkCooldown(a, 30*time.Minute, "siwc_not_eligible")
	case "subscription_sharing_usage_limit_exceeded":
		var body []byte
		if len(payload) > 0 {
			body = payload[0]
		}
		applySIWCUsageLimit(e.store, a, body, auth.SIWCAgentFromContext(ctx))
	}
}
