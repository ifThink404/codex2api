package proxy

import (
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/auth"
)

func isSIWCUsageLimitError(body []byte) bool {
	return strings.EqualFold(firstGJSONString(body, "error.code", "response.error.code", "response.status_details.error.code", "code"), "subscription_sharing_usage_limit_exceeded")
}

// Only shared quota rejections use this parser. Prefer the explicit reset,
// then relative seconds, then HTTP Retry-After. Validate before converting
// durations so a millisecond timestamp or overflow cannot create a long ban.
func siwcResetAt(body []byte, resp *http.Response, now time.Time) time.Time {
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
	now := time.Now()
	var until time.Time
	switch {
	case store == nil || account == nil:
		until = account.SIWCUsageLimitUntil(now, siwcResetAt(body, resp, now))
	case lease.ClaimUsageLimitFailure():
		until = store.MarkSIWCUsageLimited(account, siwcResetAt(body, resp, now))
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
