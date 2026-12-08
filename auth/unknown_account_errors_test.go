package auth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUnknownAccountErrorProtection(t *testing.T) {
	previous := unknownAccountErrorProtectionDisabled.Load()
	t.Cleanup(func() { SetUnknownAccountErrorProtectionDisabled(previous) })
	SetUnknownAccountErrorProtectionDisabled(false)
	s := NewStore(nil, nil, nil)
	t.Cleanup(s.Stop)
	a := &Account{DBID: 1, AccessToken: "test-token", Status: StatusReady}
	for _, reason := range []string{"unknown", "forbidden", "future_unclassified_error"} {
		s.MarkCooldownWithError(a, time.Hour, reason, "unknown upstream error")
		require.Equal(t, StatusReady, a.Status)
		require.True(t, a.IsAvailable())
		// Previously persisted unknown fences follow the same policy.
		a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, reason, time.Now().Add(time.Hour)
		require.True(t, a.IsAvailable())
		require.Equal(t, "active", a.RuntimeStatus())
		a.Status, a.CooldownReason, a.CooldownUtil = StatusReady, "", time.Time{}
	}
	for _, reason := range []string{"unauthorized", SIWCUsageLimitCooldownReason, "siwc_not_eligible", "quota_paused", "payment_required", "rate_limited", "overload_paused", "server_error", "server_is_overloaded", "quality_degraded", "grok_empty_stream"} {
		require.False(t, IgnoreUnknownAccountCooldown(reason), reason)
	}
	for _, reason := range []string{"server_error", "server_is_overloaded"} {
		s.MarkCooldown(a, time.Minute, reason)
		require.Equal(t, StatusCooldown, a.Status)
		require.False(t, a.IsAvailable(), reason)
		require.Equal(t, reason, a.RuntimeStatus())
		a.Status, a.CooldownReason, a.CooldownUtil = StatusReady, "", time.Time{}
	}
	a.Status = StatusError
	require.False(t, a.IsAvailable())
	a.Status, a.Disabled = StatusReady, 1
	require.False(t, a.IsAvailable())
	a.Disabled = 0
	SetUnknownAccountErrorProtectionDisabled(true)
	s.MarkCooldown(a, time.Hour, "future_unclassified_error")
	require.Equal(t, StatusCooldown, a.Status)
	require.False(t, a.IsAvailable())
}
