package database

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLongContextBillingTogglePreservesServiceTierRates(t *testing.T) {
	previous := LongContextBillingEnabled()
	t.Cleanup(func() { SetLongContextBillingEnabled(previous); SetModelPricingOverrides(nil) })
	SetModelPricingOverrides(map[string]ModelPricingOverride{
		"billing-toggle-test": {
			Input: 1, CachedInput: 0.1, Output: 5,
			InputLong: 3, CachedInputLong: 0.3, OutputLong: 7,
			InputPriority: 2, CachedInputPriority: 0.2, OutputPriority: 10,
			InputLongPriority: 6, CachedInputLongPriority: 0.6, OutputLongPriority: 14,
			LongContextThresholdTokens: 200000,
		},
	})
	saved := *GetModelPricing("billing-toggle-test")
	for _, tc := range []struct {
		tier    string
		on, off float64
	}{
		{"default", 0.637, 0.215},
		{"priority", 1.274, 0.43},
		{"fast", 1.274, 0.43},
		{"ultrafast", 3.822, 1.29},
		{"flex", 0.3185, 0.1075},
	} {
		t.Run(tc.tier, func(t *testing.T) {
			for _, enabled := range []bool{true, false, true} {
				SetLongContextBillingEnabled(enabled)
				result := CalculateCostBreakdown(300000, 1000, 100000, "billing-toggle-test", tc.tier)
				want := tc.off
				if enabled {
					want = tc.on
				}
				require.InDelta(t, want, result.TotalCost, 1e-10)
				require.Equal(t, enabled, result.LongContext)
				require.Equal(t, 200000, result.LongContextThreshold)
				require.Equal(t, saved, *GetModelPricing("billing-toggle-test"), "the switch must retain stored rates")
			}
		})
	}
	SetLongContextBillingEnabled(false)
	write := CalculateCostBreakdownWithCacheWrites(300000, 1000, 100000, 1000, 500, "billing-toggle-test", "default")
	require.Equal(t, 1.25, write.CacheWrite5mPricePerMToken)
	require.Equal(t, 2.0, write.CacheWrite1hPricePerMToken)
	usage := &UsageLogInput{Model: "billing-toggle-test", InputTokens: 300000, OutputTokens: 1000, CachedTokens: 100000, BillingServiceTier: "fast"}
	require.InDelta(t, 0.43, UsageLogBilledCost(usage), 1e-10)
	imageOff := CalculateCostBreakdown(300000, 1000, 100000, "gpt-image-2.5-flare", "fast")
	SetLongContextBillingEnabled(true)
	require.Equal(t, imageOff, CalculateCostBreakdown(300000, 1000, 100000, "gpt-image-2.5-flare", "fast"))
	require.False(t, CalculateCostBreakdown(199999, 0, 0, "billing-toggle-test", "default").LongContext)
	require.True(t, CalculateCostBreakdown(200000, 0, 0, "billing-toggle-test", "default").LongContext)
}

func TestLongContextBillingPersistenceAndIndependentUpdates(t *testing.T) {
	previous := LongContextBillingEnabled()
	t.Cleanup(func() { SetLongContextBillingEnabled(previous); SetModelPricingOverrides(nil) })
	require.True(t, LongContextBillingEnabledFromSettings(nil))
	require.True(t, LongContextBillingEnabledFromSettings(&SystemSettings{}))
	path := filepath.Join(t.TempDir(), "billing-policy.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	require.NoError(t, db.UpdateModelPricingSettings(t.Context(), "{}", "https://prices.example.test/prices.json"))
	stale, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.True(t, LongContextBillingEnabledFromSettings(stale))
	require.NoError(t, db.UpdateLongContextBillingEnabled(t.Context(), false))
	require.False(t, LongContextBillingEnabled())
	// A full settings save and price sync must not re-enable the separate policy.
	require.NoError(t, db.UpdateSystemSettings(t.Context(), stale))
	_, err = db.MutateModelPricingSettings(t.Context(), nil, func(prices map[string]ModelPricingOverride) error {
		prices["billing-toggle-test"] = ModelPricingOverride{Source: ModelPricingSourceSynced, Input: 1, InputLong: 3}
		return nil
	})
	require.NoError(t, err)
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	loaded, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.False(t, LongContextBillingEnabledFromSettings(loaded))
	require.Equal(t, "https://prices.example.test/prices.json", loaded.ModelPricingSyncURL)
	SetLongContextBillingEnabled(true) // Simulate the initial runtime value on restart.
	SetLongContextBillingEnabled(LongContextBillingEnabledFromSettings(loaded))
	require.False(t, LongContextBillingEnabled())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Error(t, db.UpdateLongContextBillingEnabled(ctx, true))
	require.False(t, LongContextBillingEnabled(), "a failed save must not change active billing")
	require.NoError(t, db.UpdateLongContextBillingEnabled(t.Context(), true))
	require.True(t, LongContextBillingEnabled())
}

func TestLongContextBillingLegacySchemaDefaultsEnabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-pricing.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	require.NoError(t, db.UpdateModelPricingSettings(t.Context(), "{}", ""))
	_, err = db.conn.ExecContext(t.Context(), "ALTER TABLE system_settings DROP COLUMN long_context_billing_enabled")
	require.NoError(t, err)
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	settings, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.True(t, LongContextBillingEnabledFromSettings(settings))
}
