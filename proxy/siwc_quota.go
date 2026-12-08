package proxy

import (
	"strings"
	"time"

	"github.com/codex2api/auth"
)

func isSIWCUsageLimitError(body []byte) bool {
	return strings.EqualFold(firstGJSONString(body, "error.code", "response.error.code", "response.status_details.error.code", "code"), "subscription_sharing_usage_limit_exceeded")
}

func applySIWCUsageLimit(store *auth.Store, account *auth.Account, body []byte, leases ...*auth.SIWCAgentLease) codex429Decision {
	now := time.Now()
	reset, _ := parseRetryAfterResetAt(body, now)
	until := account.SIWCUsageLimitUntil(now, reset)
	if store != nil && account != nil && (len(leases) == 0 || leases[0].ClaimUsageLimitFailure()) {
		until = store.MarkSIWCUsageLimited(account, reset)
	}
	decision := codex429Decision{Scope: rateLimitScopeAccount, Reason: auth.SIWCUsageLimitCooldownReason, ResetAt: until}
	if until.After(now) {
		decision.Cooldown = until.Sub(now)
	}
	return decision
}
