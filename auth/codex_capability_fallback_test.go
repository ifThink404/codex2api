package auth

import (
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestCodexNativeCapabilityAllowedGate(t *testing.T) {
	nativeOff := false
	newRefund := func() *Account {
		return &Account{
			DBID:                           101,
			UpstreamType:                   UpstreamSIWC,
			SIWCEnabled:                    true,
			SIWCGranted:                    true,
			CodexNative:                    &nativeOff,
			PlanType:                       "promax",
			AccessToken:                    "native-at",
			RefreshToken:                   "native-rt",
			Status:                         StatusReady,
			CodexCapabilityFallbackEnabled: true,
		}
	}

	for _, tc := range []struct {
		name   string
		mutate func(*Account)
	}{
		{"enabled_refund_promax_still_disabled", func(*Account) {}},
		{"enabled_case_normalized_promax_still_disabled", func(a *Account) { a.PlanType = " ProMax " }},
		{"refresh_token_only_still_disabled", func(a *Account) { a.AccessToken = "" }},
		{"session_token_only_still_disabled", func(a *Account) { a.AccessToken, a.RefreshToken, a.SessionToken = "", "", "st" }},
		{"switch_off", func(a *Account) { a.CodexCapabilityFallbackEnabled = false }},
		{"siwc_disabled", func(a *Account) { a.SIWCEnabled = false }},
		{"plan_pro", func(a *Account) { a.PlanType = "pro" }},
		{"plan_plus", func(a *Account) { a.PlanType = "plus" }},
		{"plan_free", func(a *Account) { a.PlanType = "free" }},
		{"plan_empty", func(a *Account) { a.PlanType = "" }},
		{"no_native_credentials", func(a *Account) { a.AccessToken, a.RefreshToken, a.SessionToken = "", "", "" }},
		{"relay_style_openai", func(a *Account) { a.UpstreamType = UpstreamOpenAIResponses; a.APIKey = "relay-key" }},
		{"relay_style_grok", func(a *Account) { a.UpstreamType = "grok"; a.APIKey = "grok-key" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newRefund()
			tc.mutate(a)
			require.False(t, a.CodexNativeCapabilityAllowed(), "native Codex capability fallback must stay disabled")
			require.False(t, a.CodexNativeCapabilityEligible(time.Now()), "native Codex capability eligibility must stay disabled")
		})
	}

	a := newRefund()
	require.True(t, a.UsesSIWCInference(), "UsesSIWCInference must stay true for dual-credential refund accounts")
	require.False(t, a.CodexInferenceRouteAllows("native", "gpt-6.3-astra", false), "default native route gate must stay closed while SIWCEnabled=true")
	require.True(t, a.CodexInferenceRouteAllows("siwc", "gpt-6.3-astra", false))
}

func TestCodexNativeCapabilityCooldownAnd7dIsolation(t *testing.T) {
	now := time.Now()
	a := &Account{
		DBID:                           202,
		UpstreamType:                   UpstreamSIWC,
		SIWCEnabled:                    true,
		PlanType:                       "promax",
		AccessToken:                    "native-at",
		RefreshToken:                   "native-rt",
		Status:                         StatusReady,
		CodexCapabilityFallbackEnabled: true,
	}
	store := NewStore(nil, nil, nil)
	store.AddAccount(a)
	require.False(t, a.CodexNativeCapabilityAllowed())
	require.False(t, a.CodexNativeCapabilityEligible(now))

	a.Mu().Lock()
	a.UsagePercent7dValid = true
	a.UsagePercent7d = 100
	a.Reset7dAt = now.Add(2 * time.Hour)
	a.Mu().Unlock()
	require.False(t, a.CodexNativeCapabilityEligible(now))
	require.False(t, a.CodexNativeCapabilityAllowed())

	a.Mu().Lock()
	a.Reset7dAt = now.Add(-time.Minute)
	a.Mu().Unlock()
	require.False(t, a.CodexNativeCapabilityEligible(now))

	until := store.MarkNativeCapabilityCooldown(a, 10*time.Minute, "native_capability_rate_limited")
	require.True(t, until.After(now))
	require.True(t, a.IsNativeCapabilityRateLimited(now))
	require.False(t, a.CodexNativeCapabilityEligible(now))
	require.False(t, a.CodexNativeCapabilityAllowed())
	require.True(t, a.IsAvailable(), "SIWC dispatch availability must remain intact")
	a.Mu().RLock()
	sharedCooldown := a.CooldownUtil
	a.Mu().RUnlock()
	require.Equal(t, StatusReady, a.Status)
	require.True(t, sharedCooldown.IsZero(), "shared account CooldownUtil must not be modified")

	store.ClearNativeCapabilityCooldown(a)
	require.False(t, a.IsNativeCapabilityRateLimited(now))
	require.False(t, a.CodexNativeCapabilityEligible(now))

	store.ApplyAccountCodexCapabilityFallback(a.ID(), database.OptionalBool{Set: true, Value: false})
	require.False(t, a.CodexNativeCapabilityAllowed())
}
