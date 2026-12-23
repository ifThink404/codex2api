package auth

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCCreditConditionAddsOnlyCurrentFullQuotaRequirement(t *testing.T) {
	for _, tc := range []struct {
		name                                        string
		condition, local, valid5h, valid7d, expired bool
		pct5h, pct7d                                float64
		want                                        bool
	}{
		{"legacy_unknown", false, true, false, false, false, 0, 0, true},
		{"legacy_low", false, true, true, true, false, 20, 30, true},
		{"below_100", true, true, true, true, false, 99.9, 99, false},
		{"full_5h", true, true, true, true, false, 100, 20, true},
		{"full_7d", true, true, true, true, false, 20, 100, true},
		{"expired", true, true, true, true, true, 100, 100, false},
		{"unknown", true, true, false, false, false, 100, 100, false},
		{"local_off", true, false, true, true, false, 100, 100, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg atomic.Pointer[database.SIWCCreditPolicyConfig]
			cfg.Store(&database.SIWCCreditPolicyConfig{RequireFullQuota: tc.condition})
			reset := time.Now().Add(time.Hour)
			if tc.expired {
				reset = time.Now().Add(-time.Second)
			}
			a := &Account{SIWCEnabled: true, CreditEnabled: tc.local, CreditSkipUsageWindow: tc.local, siwcCreditPolicy: &cfg,
				UsagePercent5h: tc.pct5h, UsagePercent5hValid: tc.valid5h, Reset5hAt: reset,
				UsagePercent7d: tc.pct7d, UsagePercent7dValid: tc.valid7d, Reset7dAt: reset}
			require.Equal(t, tc.want, a.SkipsUsageWindowLimits())
		})
	}
}

func TestSIWCCreditConditionDoesNotGateNormalRequestsOrReleaseReal429(t *testing.T) {
	for _, indexed := range []bool{false, true} {
		t.Run(fmt.Sprint(indexed), func(t *testing.T) {
			s, a := agentStoreFixture(t, 1, 1)
			s.SetFastSchedulerEnabled(indexed)
			yes := true
			s.ApplyAccountCredit(a.ID(), &yes, &yes)
			s.SetSIWCCreditPolicy(database.SIWCCreditPolicyConfig{RequireFullQuota: true})
			a.SetUsageSnapshot5h(20, time.Now().Add(time.Hour))
			policy := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(t.Context(), "owner", "session", "")
			selected := s.NextExcludingWithDispatch(0, nil, nil, policy)
			require.Same(t, a, selected, "ordinary requests never wait for upstream permission evidence")
			s.Release(selected)
			a.SetUsageSnapshot5h(100, time.Now().Add(time.Hour))
			require.True(t, a.SkipsUsageWindowLimits())
			s.MarkSIWCUsageLimited(a, time.Now().Add(time.Hour))
			for _, condition := range []bool{false, true} {
				s.SetSIWCCreditPolicy(database.SIWCCreditPolicyConfig{RequireFullQuota: condition})
				require.False(t, s.ReleaseUsageWindowCooldownForCredits(a))
				require.True(t, a.SIWCUsageLimited(), "neither the switch nor a full snapshot cancels an actual upstream limit")
				require.Nil(t, s.NextExcludingWithDispatch(0, nil, nil, policy))
			}
		})
	}
}

func TestSIWCCreditConditionRechecksAfterReset(t *testing.T) {
	s, a := agentStoreFixture(t, 1)
	yes := true
	s.ApplyAccountCredit(a.ID(), &yes, &yes)
	s.SetSIWCCreditPolicy(database.SIWCCreditPolicyConfig{RequireFullQuota: true})
	a.SetUsageSnapshot5h(100, time.Now().Add(time.Hour))
	require.True(t, a.SkipsUsageWindowLimits())
	a.SetUsageSnapshot5h(0, time.Now().Add(5*time.Hour))
	require.False(t, a.SkipsUsageWindowLimits())
	require.Equal(t, "quota_condition_not_met", a.SIWCCreditPolicySnapshot().Reason)
	s.SetSIWCCreditPolicy(database.SIWCCreditPolicyConfig{})
	require.True(t, a.SkipsUsageWindowLimits(), "off restores the original local rule")
}

func TestSIWCCreditConditionLeavesNativeCreditRulesUnchanged(t *testing.T) {
	var cfg atomic.Pointer[database.SIWCCreditPolicyConfig]
	cfg.Store(&database.SIWCCreditPolicyConfig{RequireFullQuota: true})
	a := &Account{CreditEnabled: true, CreditSkipUsageWindow: true, siwcCreditPolicy: &cfg,
		CreditsValid: true, CreditsHasCredits: true, CreditsBalance: "10"}
	require.True(t, a.SkipsUsageWindowLimits(), "the SIWC condition must not change native credit eligibility")
	a.CreditsBalance = "0"
	require.False(t, a.SkipsUsageWindowLimits())
}

func BenchmarkSIWCCreditQuotaCondition(b *testing.B) {
	var cfg atomic.Pointer[database.SIWCCreditPolicyConfig]
	cfg.Store(&database.SIWCCreditPolicyConfig{RequireFullQuota: true})
	a := &Account{SIWCEnabled: true, CreditEnabled: true, CreditSkipUsageWindow: true, siwcCreditPolicy: &cfg,
		UsagePercent5hValid: true, UsagePercent5h: 100, Reset5hAt: time.Now().Add(time.Hour)}
	b.ReportAllocs()
	for b.Loop() {
		a.SkipsUsageWindowLimits()
	}
}
