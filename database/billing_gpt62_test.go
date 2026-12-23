package database

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGPT62PricingAliasesAndContextTiers(t *testing.T) {
	SetModelPricingOverrides(nil)
	t.Cleanup(func() { SetModelPricingOverrides(nil) })
	for _, tc := range []struct {
		model       string
		short, long float64
	}{
		{"gpt-6.2-astra", 0.46, 4.10},
		{"gpt-6.2-sol", 0.115, 1.025},
	} {
		t.Run(tc.model, func(t *testing.T) {
			for _, alias := range []string{tc.model, tc.model + "-high", "openai/" + tc.model + "(max)"} {
				require.Equal(t, tc.model, CanonicalBillingModelKey(alias))
				require.Equal(t, tc.model, PricingManagementModelKey(alias))
				require.Empty(t, ModelPricingWarningFor(alias))
				for _, tier := range []struct {
					name       string
					multiplier float64
				}{{"standard", 1}, {"fast", 2}, {"flex", 0.5}, {"ultrafast", 6}} {
					// Ultrafast uses the gateway's fixed 6x Standard policy.
					short := CalculateCostBreakdown(100000, 1000, 50000, alias, tier.name)
					long := CalculateCostBreakdown(300000, 1000, 50000, alias, tier.name)
					require.InDelta(t, tc.short*tier.multiplier, short.TotalCost, 1e-10)
					require.InDelta(t, tc.long*tier.multiplier, long.TotalCost, 1e-10)
					require.False(t, short.LongContext)
					require.True(t, long.LongContext)
				}
			}
			require.False(t, CalculateCostBreakdown(271999, 1000, 0, tc.model, "standard").LongContext)
			require.True(t, CalculateCostBreakdown(272001, 1000, 0, tc.model, "standard").LongContext)
		})
	}
	// The older Astra's deliberate no-surcharge policy remains independent.
	require.False(t, CalculateCostBreakdown(300000, 1000, 50000, "gpt-6-astra", "standard").LongContext)
}

func TestGPT62PricingPreservesCustomAliases(t *testing.T) {
	SetModelPricingOverrides(nil)
	t.Cleanup(func() { SetModelPricingOverrides(nil) })
	for _, model := range []string{"gpt-6.2-astra", "gpt-6.2-sol"} {
		SetModelPricingOverrides(map[string]ModelPricingOverride{
			model:           {Source: ModelPricingSourceSynced, Input: 3, CachedInput: 0.3, Output: 15},
			model + "-high": {Source: ModelPricingSourceCustom, Output: 99},
		})
		require.Equal(t, 3.0, GetModelPricing(model+"(max)").InputPricePerMToken)
		require.Equal(t, 15.0, GetModelPricing(model+"(max)").OutputPricePerMToken)
		require.Equal(t, 99.0, GetModelPricing(model+"-high").OutputPricePerMToken)
		require.Equal(t, model+"-high", PricingManagementModelKey(model+"-high"))
	}
}
