package auth

import (
	"strings"
	"sync/atomic"
)

// Inverted storage makes the protection enabled for existing installations.
var unknownAccountErrorProtectionDisabled atomic.Bool

func SetUnknownAccountErrorProtectionDisabled(disabled bool) {
	unknownAccountErrorProtectionDisabled.Store(disabled)
}

func KeepAccountsAvailableOnUnknownErrors() bool {
	return !unknownAccountErrorProtectionDisabled.Load()
}

// Preserve authoritative credential, quota and explicit operator policy fences.
// Generic denials and unclassified reasons must not create a new account fence.
func IgnoreUnknownAccountCooldown(reason string) bool {
	if !KeepAccountsAvailableOnUnknownErrors() {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case "", "unauthorized", "credential_refresh", "version_required", "payment_required",
		"rate_limited", "rate_limited_5h", "rate_limited_7d", ResponsesRateLimitedCooldownReason,
		SIWCUsageLimitCooldownReason, "usage_limited", "usage_limit", "siwc_not_eligible",
		"quota_paused", "overload_paused", "quota_exhausted", "spark_usage_limit",
		"server_error", "server_is_overloaded",
		"quality_degraded", "grok_empty_stream":
		return false
	default:
		return true
	}
}

// Recompute existing in-memory cooldowns when an administrator changes policy.
// Never reset credentials, disabled flags, hard errors or confirmed bans.
func (s *Store) RefreshUnknownAccountErrorProtection() {
	if s == nil {
		return
	}
	s.recomputeAllAccountSchedulerState()
	s.rebuildFastScheduler()
}
