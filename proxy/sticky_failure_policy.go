package proxy

import (
	"net/http"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
)

// sessionFailureDisposition separates retry routing from affinity lifetime.
// The old implementation coupled both decisions by unbinding before it knew
// whether a retry would happen, which made a client-side retry migrate the
// whole conversation even when the configured retry budget was zero.
type sessionFailureDisposition struct {
	retrySameAccount bool
	retainAffinity   bool
	pinAffinity      bool
	reportAccount    bool
	permanentAccount bool
}

func isPermanentAccountHTTPFailure(statusCode int, body []byte) bool {
	switch statusCode {
	case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden, http.StatusUpgradeRequired:
		return true
	case http.StatusBadRequest:
		return isCodexModelUnsupportedError(body)
	}
	return IsDeactivatedWorkspaceError(body) || IsUsageLimitReachedError(body)
}

func isRequestScopedHTTPFailure(statusCode int, body []byte) bool {
	if statusCode < 400 || statusCode >= 500 || statusCode == http.StatusTooManyRequests {
		return false
	}
	return !isPermanentAccountHTTPFailure(statusCode, body)
}

func (h *Handler) httpSessionFailureDisposition(statusCode int, body []byte, shouldRetry bool) sessionFailureDisposition {
	if isUpstreamRequestBufferLimit(statusCode, body) {
		// Retrying/rotating resends the same large history. This is neither an
		// account credential failure nor proof that its healthy WS must be lost.
		return sessionFailureDisposition{retainAffinity: true}
	}
	if isHardStopUpstreamPolicy(body) {
		return sessionFailureDisposition{retainAffinity: true}
	}
	permanent := isPermanentAccountHTTPFailure(statusCode, body)
	requestScoped := isRequestScopedHTTPFailure(statusCode, body)
	sticky := h.stickyTransportRetryEnabled()
	if statusCode == http.StatusTooManyRequests {
		sticky = currentRateLimitRetryPolicy() != database.RateLimitRetryRotate
		shouldRetry = shouldRetry && !rateLimitRetryDisabled()
	}
	retrySame := sticky && shouldRetry && !permanent
	retain := requestScoped || (sticky && !permanent)
	return sessionFailureDisposition{
		retrySameAccount: retrySame,
		retainAffinity:   retain,
		pinAffinity:      sticky && !permanent && !requestScoped,
		reportAccount:    !requestScoped && !retrySame,
		permanentAccount: permanent,
	}
}

func (h *Handler) streamSessionFailureDisposition(outcome streamOutcome, payload []byte, shouldRetry bool) sessionFailureDisposition {
	if outcome.accountNeutral {
		return sessionFailureDisposition{retainAffinity: true, retrySameAccount: shouldRetry && outcome.failureKind == "siwc_child_unauthorized"}
	}
	body := payload
	if len(body) == 0 {
		body = outcome.failurePayload
	}
	if len(body) == 0 && outcome.failureMessage != "" {
		body = []byte(outcome.failureMessage)
	}
	status := outcome.logStatusCode
	if streamOutcomeUsesRateLimitBudget(outcome) {
		status = http.StatusTooManyRequests
	}
	if isHardStopUpstreamPolicy(body) {
		return sessionFailureDisposition{retainAffinity: true}
	}
	disposition := h.httpSessionFailureDisposition(status, body, shouldRetry)
	switch outcome.failureKind {
	case "usage_limit", "spark_usage_limit", "rate_limited_5h", "rate_limited_7d":
		return sessionFailureDisposition{reportAccount: true, permanentAccount: true}
	}
	return disposition
}

func (h *Handler) httpSessionFailureDispositionForUpstream(account *auth.Account, resp *http.Response, body []byte, shouldRetry bool, policy database.ContinuousRetryPolicy) sessionFailureDisposition {
	if resp != nil && resp.Request != nil && nativeCapabilityActiveForRequest(resp.Request.Context()) {
		return sessionFailureDisposition{retainAffinity: true, reportAccount: isNativeCapabilityRetryableHTTPStatus(resp.StatusCode, body)}
	}
	if isHardStopUpstreamPolicy(body) {
		return sessionFailureDisposition{retainAffinity: true}
	}
	if scope := accountNeutralFailure(resp.StatusCode, body, resp, ""); scope != "" {
		return sessionFailureDisposition{retainAffinity: true, retrySameAccount: shouldRetry && scope == "siwc_child_unauthorized"}
	}
	disposition := h.httpSessionFailureDispositionForPolicy(resp.StatusCode, body, shouldRetry, policy)
	if isSIWCChildTransientForbidden(resp, resp.StatusCode, body) {
		// Keep the retry/affinity decision, but do not penalize healthy siblings
		// through the parent score or cooldown. The executor observed the child.
		disposition.reportAccount = false
		return disposition
	}
	if account != nil && !account.IsRelayStyle() && resp.StatusCode == http.StatusTooManyRequests {
		// An actual HTTP/dial 429 may identify the exhausted window only in
		// response headers. This is not the successful stream's usage snapshot.
		window, _, _ := classifyCodex429Window(resp, time.Now())
		if window != codexRateLimitWindowUnknown {
			return sessionFailureDisposition{reportAccount: true, permanentAccount: true}
		}
	}
	return disposition
}

// Classify the scope before consuming a retry, recording a failure, or changing
// affinity. A rejected SIWC lease has already fenced the affected child.
func (h *Handler) assessUpstreamHTTPFailure(account *auth.Account, resp *http.Response, body []byte, model string, general, rate *int, maxGeneral, maxRate int, retryEnabled bool, policy database.ContinuousRetryPolicy) (bool, sessionFailureDisposition, string) {
	status := resp.StatusCode
	if resp.Request != nil && nativeCapabilityActiveForRequest(resp.Request.Context()) {
		if isHardStopUpstreamPolicy(body) {
			return false, sessionFailureDisposition{retainAffinity: true}, "safety_policy"
		}
		if !isNativeCapabilityRetryableHTTPStatus(status, body) {
			return false, sessionFailureDisposition{retainAffinity: true}, upstreamErrorKind(status, body, codex429Decision{})
		}
		retry := false
		if retryEnabled {
			switch status {
			case http.StatusTooManyRequests, http.StatusUnauthorized, http.StatusForbidden, http.StatusPaymentRequired, http.StatusBadRequest:
				limit := nativeCapabilityRateLimitBudget(maxRate)
				if rate != nil && retryBudgetAvailable(*rate, limit) {
					*rate++
					retry = true
				}
			default:
				limit := maxGeneral
				if limit >= 0 && limit < nativeCapabilityRateLimitRetryFloor {
					limit = nativeCapabilityRateLimitRetryFloor
				}
				if general != nil && retryBudgetAvailable(*general, limit) {
					*general++
					retry = true
				}
			}
		}
		return retry, sessionFailureDisposition{retainAffinity: true, reportAccount: true}, upstreamErrorKind(status, body, codex429Decision{})
	}
	if isHardStopUpstreamPolicy(body) {
		kind := upstreamCyberPolicyCode(responseFailedErrorBody(body))
		if kind == "" {
			kind = "safety_policy"
		}
		return false, sessionFailureDisposition{retainAffinity: true}, kind
	}
	if scope := accountNeutralFailure(status, body, resp, model); scope != "" {
		retry := retryEnabled && scope == "siwc_child_unauthorized" && general != nil && retryBudgetAvailable(*general, maxGeneral)
		if retry {
			*general++
		}
		return retry, sessionFailureDisposition{retainAffinity: true, retrySameAccount: retry}, scope
	}
	if resp.Request != nil && preserveEncryptedItems(resp.Request.Context()) && encryptedContextStatus(status) && isRejectedEncryptedContentFailure(body) {
		return false, sessionFailureDisposition{retainAffinity: true}, "encrypted_context"
	}
	// A missing mandatory call was detected after inference. Replaying this
	// 502 could execute the same conversation turn twice.
	if account != nil && account.IsSIWC() && (status == http.StatusBadGateway || status == http.StatusBadRequest) {
		if code := nativeSearchTerminalCode(body); code != "" {
			return false, sessionFailureDisposition{retainAffinity: true}, code
		}
	}
	retry := retryEnabled && h.shouldRetryUpstreamHTTPStatus(status, body, general, rate, maxGeneral, maxRate, policy)
	disposition := h.httpSessionFailureDispositionForUpstream(account, resp, body, retry, policy)
	return retry, disposition, upstreamErrorKind(status, body, codex429Decision{})
}

func (h *Handler) reportUpstreamHTTPFailure(account *auth.Account, resp *http.Response, body []byte, model string, latency time.Duration) string {
	if resp != nil && resp.Request != nil && nativeCapabilityActiveForRequest(resp.Request.Context()) {
		decision := h.applyNativeCapabilityCooldown(account, resp.StatusCode, body, resp, model)
		return upstreamErrorKind(resp.StatusCode, body, decision)
	}
	if kind := classifyHTTPFailure(resp.StatusCode); kind != "" && !antigravityNonPenalizingUpstreamFailure(account, resp.StatusCode, body) {
		h.store.ReportRequestFailure(account, kind, latency)
	}
	decision := h.applyCooldownForModel(account, resp.StatusCode, body, resp, model)
	return upstreamErrorKind(resp.StatusCode, body, decision)
}

// A temporary 429 must not cool the owner before a permitted same-account
// retry selects it again. Quota exhaustion and Spark's separately classified
// window limits are still applied immediately.
func (h *Handler) deferStickyStream429Cooldown(account *auth.Account, outcome streamOutcome, payload []byte, model string, retryPossible bool, policy database.ContinuousRetryPolicy) bool {
	return retryPossible && account != nil && !account.IsRelayStyle() && !isProOnlyModel(model) &&
		outcome.logStatusCode == http.StatusTooManyRequests &&
		h.streamSessionFailureDispositionForPolicy(outcome, payload, true, policy).retrySameAccount
}

func (h *Handler) pendingStickyStream429Retry(account *auth.Account, outcome streamOutcome, payload []byte, model string, generalRetries, rateLimitRetries, maxRetries, maxRateLimitRetries int, wrote bool, contextErr, writeErr error, policy database.ContinuousRetryPolicy) bool {
	if !h.deferStickyStream429Cooldown(account, outcome, payload, model, true, policy) {
		return false
	}
	// Copies of the counters: only the actual retry branch consumes the budget.
	return shouldTransparentRetryStreamWithBudgets(outcome, &generalRetries, &rateLimitRetries, maxRetries, maxRateLimitRetries, wrote, contextErr, writeErr, policy)
}

func (h *Handler) transportSessionFailureDisposition(shouldRetry bool, allowSticky bool) sessionFailureDisposition {
	sticky := allowSticky && h.stickyTransportRetryEnabled()
	return sessionFailureDisposition{
		retrySameAccount: sticky && shouldRetry,
		retainAffinity:   sticky,
		pinAffinity:      sticky,
		reportAccount:    !sticky || !shouldRetry,
	}
}

func (h *Handler) applySessionFailureAffinity(affinityKey string, account *auth.Account, disposition sessionFailureDisposition) {
	if h == nil || h.store == nil || account == nil {
		return
	}
	if disposition.retainAffinity {
		if disposition.pinAffinity {
			h.store.PinSessionAffinityAfterTransientFailure(affinityKey, account.ID())
		}
		return
	}
	h.store.UnbindSessionAffinity(affinityKey, account.ID())
}
