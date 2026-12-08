package database

import (
	"testing"
)

func TestCurrentOpenAIChargesIncludeCacheAndLongContext(t *testing.T) {
	SetModelPricingOverrides(nil)
	t.Cleanup(func() { SetModelPricingOverrides(nil) })
	for _, tt := range []struct {
		model       string
		short, long float64
		longTier    bool
	}{
		{"gpt-6.1-sol", 0.115, 1.025, true},
		{"gpt-6-sol", 0.12, 1.035, true},
		{"gpt-6-luna", 0.006, 0.05175, true},
		{"gpt-5.6-sol", 0.24, 2.07, true},
		{"gpt-5.6-cyber", 0.7625, 3.2625, false},
		{"gpt-5.5-cyber", 0.7625, 3.2625, false},
	} {
		t.Run(tt.model, func(t *testing.T) {
			for _, tier := range []struct {
				name       string
				multiplier float64
			}{{"standard", 1}, {"fast", 2}, {"ultrafast", 6}, {"flex", 0.5}} {
				short := CalculateCostBreakdown(100000, 1000, 50000, tt.model, tier.name)
				long := CalculateCostBreakdown(300000, 1000, 50000, tt.model, tier.name)
				assertFloatEqual(t, short.TotalCost, tt.short*tier.multiplier)
				assertFloatEqual(t, long.TotalCost, tt.long*tier.multiplier)
				if short.LongContext || long.LongContext != tt.longTier {
					t.Fatalf("wrong context tiers: short=%v long=%v", short.LongContext, long.LongContext)
				}
			}
		})
	}
}

func TestCurrentModelAliasesShareOverridesWithoutLosingCustomRates(t *testing.T) {
	SetModelPricingOverrides(nil)
	t.Cleanup(func() { SetModelPricingOverrides(nil) })
	SetModelPricingOverrides(map[string]ModelPricingOverride{
		"gpt-6.1-sol":   {Source: ModelPricingSourceSynced, Input: 3, CachedInput: 0.3, Output: 15},
		"gpt-6.1-terra": {Source: ModelPricingSourceCustom, Input: 4, CachedInput: 0.4, Output: 24},
		"gpt-6-sol":     {Source: ModelPricingSourceCustom, Input: 7, Output: 70},
		"gpt-5.6-sol":   {Source: ModelPricingSourceCustom, Input: 8, Output: 80},
	})
	for _, model := range []string{"gpt-6.1-sol", "gpt-6.1-sol-high", "gpt-6.1-sol(high)", "OPENAI/GPT-6.1-SOL(ULTRA)"} {
		if key := CanonicalBillingModelKey(model); key != "gpt-6.1-sol" {
			t.Fatalf("%s canonical = %q", model, key)
		}
		assertPricing(t, GetModelPricing(model), 3, 15)
	}
	for _, model := range []string{"gpt-6.1-terra", "gpt-6.1-terra-high", "gpt-6.1-terra(high)", "OPENAI/GPT-6.1-TERRA(ULTRA)"} {
		if key := CanonicalBillingModelKey(model); key != "gpt-6.1-terra" {
			t.Fatalf("%s canonical = %q", model, key)
		}
		assertPricing(t, GetModelPricing(model), 4, 24)
		assertFloatEqual(t, GetModelPricing(model).CacheReadPricePerMToken, 0.4)
	}
	assertPricing(t, GetModelPricing("gpt-6-terra"), 2, 12)
	assertPricing(t, GetModelPricing("gpt-5.6-terra"), 2, 12)
	assertPricing(t, GetModelPricing("gpt-6-sol"), 7, 70)
	assertPricing(t, GetModelPricing("gpt-5.6-cyber"), 12.5, 75)
	assertPricing(t, GetModelPricing("gpt-daybreak-red-latest"), 12.5, 75)
	assertPricing(t, GetModelPricing("gpt-daybreak-blue-latest"), 8, 80)
	SetModelPricingOverrides(map[string]ModelPricingOverride{
		"gpt-6.1-sol":      {Source: ModelPricingSourceSynced, Input: 2, Output: 10},
		"gpt-6.1-sol-high": {Source: ModelPricingSourceCustom, Output: 99},
	})
	assertPricing(t, GetModelPricing("gpt-6.1-sol-high"), 2, 99)
	if PricingManagementModelKey("gpt-6.1-sol-high") != "gpt-6.1-sol-high" {
		t.Fatal("existing custom alias became uneditable")
	}
}

func TestModelPricingWarningsDoNotPresentFallbackAsConfirmedPrice(t *testing.T) {
	SetModelPricingOverrides(nil)
	t.Cleanup(func() { SetModelPricingOverrides(nil) })
	for model, want := range map[string]string{"gpt-reserve": "fallback", "siwc-future-model": "fallback", "gpt-6.1-terra": "fallback", "gpt-6-terra": "unverified", "gpt-6.1-sol": "", "gpt-5.6-cyber": ""} {
		if got := ModelPricingWarningFor(model); got != want {
			t.Fatalf("%s: warning=%q want=%q", model, got, want)
		}
	}
	SetModelPricingOverrides(map[string]ModelPricingOverride{"siwc-future-model": {Source: ModelPricingSourceCustom, Input: 4}})
	if ModelPricingWarningFor("siwc-future-model") != "fallback" {
		t.Fatal("partial override still uses fallback output")
	}
	SetModelPricingOverrides(map[string]ModelPricingOverride{"siwc-future-model": {Source: ModelPricingSourceCustom, Input: 4, Output: 20}})
	if ModelPricingWarningFor("siwc-future-model") != "" {
		t.Fatal("complete manual rate should not be labelled generic fallback")
	}
}
