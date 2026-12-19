package proxy

import (
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestUltrafastBillingPolicyDowngradesWithoutRaisingRequestCeiling(t *testing.T) {
	database.SetModelPricingOverrides(nil)
	t.Cleanup(func() { database.SetModelPricingOverrides(nil) })
	for _, tc := range []struct {
		requested, actual, policy, want string
		cost                            float64
	}{
		{"ultrafast", "ultrafast", BillingTierPolicyActual, "ultrafast", 0.69},
		{"ultrafast", "priority", BillingTierPolicyActual, "priority", 0.23},
		{"ultrafast", " FAST ", BillingTierPolicyActual, "priority", 0.23},
		{"ultrafast", "default", BillingTierPolicyActual, "default", 0.115},
		{"ultrafast", "flex", BillingTierPolicyActual, "flex", 0.0575},
		{"ultrafast", "", BillingTierPolicyActual, "ultrafast", 0.69},
		{"ultrafast", "unknown", BillingTierPolicyActual, "ultrafast", 0.69},
		{"priority", "ultrafast", BillingTierPolicyActual, "priority", 0.23},
		{"", "ultrafast", BillingTierPolicyActual, "", 0.115},
		{"default", "ultrafast", BillingTierPolicyActual, "default", 0.115},
		{"ultrafast", "priority", BillingTierPolicyRequested, "ultrafast", 0.69},
		{"ultrafast", "default", BillingTierPolicyRequested, "ultrafast", 0.69},
	} {
		t.Run(tc.policy+"/"+tc.requested+"/"+tc.actual, func(t *testing.T) {
			got := resolveBillingServiceTierForPolicy(tc.actual, tc.requested, tc.policy)
			require.Equal(t, tc.want, got)
			require.InDelta(t, tc.cost, database.CalculateCost(100000, 1000, 50000, "gpt-6.2-sol", got), 1e-10)
		})
	}
}
