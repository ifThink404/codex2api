package auth

import (
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

// newTierConcurrencyAccount builds a parent with agentCount selectable SIWC
// children, or a plain account when agentCount is 0.
func newTierConcurrencyAccount(t *testing.T, agentCount int, perAgentBase int64) *Account {
	t.Helper()
	base := perAgentBase
	acc := &Account{
		DBID: 1, AccessToken: "token", RefreshToken: "rt", Status: StatusReady,
		PlanType: "promax", ExpiresAt: time.Now().Add(time.Hour),
		BaseConcurrencyOverride: &base,
	}
	if agentCount == 0 {
		return acc
	}
	pool := newSIWCAgentPool()
	for i := 0; i < agentCount; i++ {
		pool.agents = append(pool.agents, &siwcAgent{
			id:       string(rune('a' + i)),
			settings: database.SIWCAgentSettings{Enabled: true},
			credential: &SIWCCredentials{
				AccessToken: "at", ExpiresAt: time.Now().Add(time.Hour),
				Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"},
			},
		})
	}
	acc.UpstreamType, acc.SIWCEnabled, acc.siwcAgents = UpstreamSIWC, true, pool
	return acc
}

// degrade drives the parent's score into the warm or risky tier the same way
// production does: failures recorded against the one parent account.
func degrade(acc *Account, tier AccountHealthTier) {
	acc.FailureStreak = 0
	acc.LastTimeoutAt = time.Time{}
	switch tier {
	case HealthTierWarm:
		acc.FailureStreak = 3 // -18 => 82
	case HealthTierRisky:
		acc.FailureStreak = 4 // -24, plus -18 timeout => 58
		acc.LastTimeoutAt = time.Now()
	}
}

func limitForTier(t *testing.T, acc *Account, tier AccountHealthTier) int64 {
	t.Helper()
	acc.mu.Lock()
	defer acc.mu.Unlock()
	degrade(acc, tier)
	acc.recomputeSchedulerLocked(8)
	require.Equal(t, tier, acc.HealthTier, "test setup must reach the %s tier", tier)
	return acc.DynamicConcurrencyLimit
}

// A single misbehaving child moves the parent's score, which used to halve or
// collapse the concurrency of every sibling at once (38/agent -> 342, 171, 9
// across 9 agents). SIWC caps a recovering child on its own instead.
func TestSIWCKeepsPerAgentConcurrencyAcrossHealthTiers(t *testing.T) {
	acc := newTierConcurrencyAccount(t, 9, 38)
	for _, tier := range []AccountHealthTier{HealthTierHealthy, HealthTierWarm, HealthTierRisky} {
		require.Equal(t, int64(342), limitForTier(t, acc, tier), "tier %s", tier)
	}

	// A banned parent still dispatches nothing.
	acc.mu.Lock()
	acc.HealthTier = HealthTierBanned
	acc.recomputeSchedulerLocked(8)
	got := acc.DynamicConcurrencyLimit
	acc.mu.Unlock()
	require.Equal(t, int64(0), got)
}

// Non-SIWC accounts keep the tier-based reduction.
func TestNonSIWCAccountStillShrinksWithHealthTier(t *testing.T) {
	acc := newTierConcurrencyAccount(t, 0, 38)
	require.Equal(t, int64(38), limitForTier(t, acc, HealthTierHealthy))
	require.Equal(t, int64(19), limitForTier(t, acc, HealthTierWarm))
	require.Equal(t, int64(1), limitForTier(t, acc, HealthTierRisky))
}

// The per-agent warmup cap still applies, in every tier.
func TestSIWCWarmupStillCapsRecoveringAgent(t *testing.T) {
	warmupCap, _ := siwcWarmupSettings()
	acc := newTierConcurrencyAccount(t, 9, 38)
	acc.siwcAgents.agents[0].warmupPending = true
	for _, tier := range []AccountHealthTier{HealthTierHealthy, HealthTierRisky} {
		want := int64(8*38 + warmupCap)
		require.Equal(t, want, limitForTier(t, acc, tier), "tier %s", tier)
	}
}
