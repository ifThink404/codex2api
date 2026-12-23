package proxy

import (
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

// SIWCUsageLimitErrorCode is the account-wide subscription quota rejection.
const SIWCUsageLimitErrorCode = "subscription_sharing_usage_limit_exceeded"

// IsSIWCUsageLimitError works for HTTP errors and terminal stream events.
func IsSIWCUsageLimitError(body []byte) bool {
	return strings.EqualFold(firstGJSONString(body, "error.code", "response.error.code", "response.status_details.error.code", "code"), SIWCUsageLimitErrorCode)
}

// IsSIWCUsageLimit429 accepts the exact SW subscription quota code on
// status-less stream errors. An explicit non-429 error always wins over
// that code and over an HTTP status synthesized by the WS adapter.
func IsSIWCUsageLimit429(resp *http.Response, body []byte) bool {
	return IsSIWCUsageLimitError(body) && gjson.ValidBytes(body) && siwcQuotaStatusAllowed(resp, body)
}

// IsSIWCQuotaTestPreview is for the admin history view only. Old tests
// kept the first 500 bytes, often just enough for the full error.code.
// Live scheduling must always validate the complete upstream event.
func IsSIWCQuotaTestPreview(httpStatus int, raw string) bool {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "{") {
		return false
	}
	switch gjson.Get(raw, "type").String() {
	case "", "error", "response.failed", "response.error", "response.incomplete", "response.completed":
	default:
		return false
	}
	code := firstGJSONString([]byte(raw), "error.code", "response.error.code", "response.status_details.error.code")
	return code == SIWCUsageLimitErrorCode && siwcQuotaStatusAllowed(&http.Response{StatusCode: httpStatus}, []byte(raw))
}

func siwcQuotaStatusAllowed(resp *http.Response, body []byte) bool {
	if resp != nil {
		status := resp.StatusCode
		if info := SIWCResponseDiagnostic(resp); info != nil && info.Transport == "websocket" {
			if info.terminalEvent {
				return info.terminalQuota429
			}
			status = info.HTTPStatus
		}
		if status != 0 && status != http.StatusOK && status != http.StatusSwitchingProtocols && status != http.StatusTooManyRequests {
			return false
		}
	}
	for _, path := range []string{
		"status_code", "status", "http_status", "http_status_code", "error.status_code", "error.status", "error.http_status", "error.http_status_code",
		"response.status_code", "response.status", "response.http_status", "response.http_status_code", "response.error.status_code", "response.error.status", "response.error.http_status", "response.error.http_status_code",
		"response.status_details.status_code", "response.status_details.error.status_code", "response.status_details.error.status", "response.status_details.error.http_status", "response.status_details.error.http_status_code",
	} {
		field := gjson.GetBytes(body, path)
		if field.Type == gjson.Null {
			continue
		}
		switch strings.TrimSpace(field.String()) {
		case "429":
			continue
		case "failed", "incomplete", "error":
			if path == "response.status" || path == "status" || path == "error.status" || path == "response.error.status" || path == "response.status_details.error.status" {
				continue
			}
		}
		return false
	}
	return true
}

// Keep native quota semantics on dual-credential accounts. A response's
// actual route takes precedence over the account's current default.
func isSIWCInferenceResponse(a *auth.Account, resp *http.Response) bool {
	if a == nil || !a.IsSIWC() {
		return false
	}
	if resp != nil && resp.Request != nil {
		ctx := resp.Request.Context()
		if SIWCResponseDiagnostic(resp) != nil || auth.SIWCAgentFromContext(ctx) != nil {
			return true
		}
		if nativeCapabilityActiveForRequest(ctx) {
			return false
		}
		if mode, _ := ctx.Value(codexTestModeKey{}).(string); mode != "" && mode != "auto" {
			return mode == "siwc"
		}
		if epoch := outboundEpochFromContext(ctx); epoch != nil && epoch.record.AccountID == a.ID() && epoch.record.UpstreamMode != "" {
			return normalizedCodexRoute(epoch.record.UpstreamMode) == "siwc"
		}
	}
	return a.UsesSIWCInference()
}

// For a confirmed quota rejection prefer the explicit reset,
// then relative seconds, then HTTP Retry-After. Validate before converting
// durations so a millisecond timestamp or overflow cannot create a long ban.
func codexQuotaResetAt(body []byte, resp *http.Response, now time.Time) time.Time {
	const maxWindow = 32 * 24 * time.Hour // allow a full monthly window plus clock skew
	ts := firstGJSONInt(body, "error.resets_at", "response.error.resets_at", "response.status_details.error.resets_at", "resets_at")
	if ts > 0 {
		at := time.Unix(ts, 0)
		if ts >= 1_000_000_000_000 {
			at = time.UnixMilli(ts)
		}
		if at.After(now) && !at.After(now.Add(maxWindow)) {
			return at
		}
	}
	secs := firstGJSONInt(body, "error.resets_in_seconds", "response.error.resets_in_seconds", "response.status_details.error.resets_in_seconds", "resets_in_seconds")
	if secs > 0 && secs <= int64(maxWindow/time.Second) {
		return now.Add(time.Duration(secs) * time.Second)
	}
	if resp != nil {
		if delay := parseRetryAfterHeaderAt(resp.Header.Get("Retry-After"), now); delay > 0 && delay <= maxWindow {
			return now.Add(delay)
		}
	}
	return time.Time{}
}

func applySIWCUsageLimit(store *auth.Store, account *auth.Account, body []byte, resp *http.Response, lease *auth.SIWCAgentLease) codex429Decision {
	if !IsSIWCUsageLimit429(resp, body) {
		return codex429Decision{}
	}
	now := time.Now()
	var until time.Time
	switch {
	case store == nil || account == nil:
		until = account.SIWCUsageLimitUntil(now, codexQuotaResetAt(body, resp, now))
	case lease.ClaimUsageLimitFailure():
		until = store.MarkSIWCUsageLimitedForLease(account, codexQuotaResetAt(body, resp, now), lease)
	default:
		// The executor and handler are observing the very same response.
		// Do not rebase a relative Retry-After or resurrect a cleared pause.
		if reason, activeUntil := account.GetCooldownSnapshot(); reason == auth.SIWCUsageLimitCooldownReason {
			until = activeUntil
		}
	}
	decision := codex429Decision{Scope: rateLimitScopeAccount, Reason: auth.SIWCUsageLimitCooldownReason, ResetAt: until}
	if until.After(now) {
		decision.Cooldown = until.Sub(now)
	}
	return decision
}
