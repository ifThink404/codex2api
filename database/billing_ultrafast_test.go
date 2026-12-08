package database

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUltrafastUsesSixTimesStandardPrices(t *testing.T) {
	SetModelPricingOverrides(map[string]ModelPricingOverride{
		"gpt-6.2-sol": {
			Source: ModelPricingSourceCustom,
			Input:  3, CachedInput: 0.3, Output: 15,
			InputLong: 9, CachedInputLong: 0.9, OutputLong: 21,
			CacheWrite5m: 3.75, CacheWrite1h: 6,
			InputPriority: 17, CachedInputPriority: 2, OutputPriority: 51,
			InputLongPriority: 23, CachedInputLongPriority: 4, OutputLongPriority: 61,
		},
	})
	t.Cleanup(func() { SetModelPricingOverrides(nil) })
	for _, model := range []string{"gpt-6.2-sol", "openai/gpt-6.2-sol(max)", "gpt-6.2-sol-high"} {
		for _, tc := range []struct {
			input                        int
			cost, in, out, cache, fastIn float64
		}{
			{100000, 1.0935, 18, 90, 1.8, 17},
			{300000, 13.8555, 54, 126, 5.4, 23},
		} {
			ultra := CalculateCostBreakdownWithCacheWrites(tc.input, 1000, 50000, 1000, 500, model, " ULTRAFAST ")
			require.InDelta(t, tc.cost, ultra.TotalCost, 1e-10, model)
			require.Equal(t, 6.0, ultra.ServiceTierCostMultiplier)
			require.Equal(t, tc.in, ultra.InputPricePerMToken)
			require.Equal(t, tc.out, ultra.OutputPricePerMToken)
			require.InDelta(t, tc.cache, ultra.CacheReadPricePerMToken, 1e-10)
			require.Equal(t, 22.5, ultra.CacheWrite5mPricePerMToken)
			require.Equal(t, 36.0, ultra.CacheWrite1hPricePerMToken)
			fast := CalculateCostBreakdown(tc.input, 1000, 50000, model, "priority")
			require.Equal(t, tc.fastIn, fast.InputPricePerMToken, "Fast must retain its custom rate")
			require.Equal(t, 1.0, fast.ServiceTierCostMultiplier)
		}
	}
}

func TestUltrafastQuotaAndStoredChargesAgree(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "ultrafast.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close(); SetModelPricingOverrides(nil) })
	SetModelPricingOverrides(nil)
	wants := map[int64]float64{92001: 0.69, 92002: 0.23, 92003: 0.115}
	for i, tiers := range []struct{ requested, actual, billing string }{
		{"ultrafast", "ultrafast", "ultrafast"},
		{"ultrafast", "priority", "priority"},
		{"", "ultrafast", ""},
	} {
		usage := &UsageLogInput{
			AccountID: int64(92001 + i), APIKeyID: 1, Endpoint: "/v1/responses",
			Model: "gpt-6.2-sol", StatusCode: 200, InputTokens: 100000, OutputTokens: 1000, CachedTokens: 50000,
			ServiceTier: tiers.actual, RequestedServiceTier: tiers.requested,
			ActualServiceTier: tiers.actual, BillingServiceTier: tiers.billing,
		}
		require.InDelta(t, wants[usage.AccountID], UsageLogBilledCost(usage), 1e-10)
		require.NoError(t, db.InsertUsageLog(t.Context(), usage))
	}
	db.FlushUsageLogs()
	logs, err := db.ListRecentUsageLogs(t.Context(), 10)
	require.NoError(t, err)
	require.Len(t, logs, 3)
	for _, log := range logs {
		require.InDelta(t, wants[log.AccountID], log.AccountBilled, 1e-10)
		require.InDelta(t, wants[log.AccountID], log.UserBilled, 1e-10)
		require.InDelta(t, wants[log.AccountID], log.TotalCost, 1e-10)
		if log.AccountID == 92001 {
			require.Equal(t, "ultrafast", log.BillingServiceTier)
			require.Equal(t, 6.0, log.RateMultiplier)
		}
	}
}

func TestUltrafastHistoricalChargesStayRecorded(t *testing.T) {
	SetModelPricingOverrides(nil)
	t.Cleanup(func() { SetModelPricingOverrides(nil) })
	log := &UsageLog{
		Model: "gpt-6.2-sol", InputTokens: 100000, OutputTokens: 1000, CachedTokens: 50000,
		RequestedServiceTier: "ultrafast", ActualServiceTier: "ultrafast", BillingServiceTier: "ultrafast",
		AccountBilled: 0.23, UserBilled: 0.23,
	}
	log.populateBillingBreakdown()
	require.Equal(t, 0.23, log.AccountBilled)
	require.Equal(t, 0.23, log.UserBilled)
	require.Equal(t, 0.23, log.TotalCost)
	require.InDelta(t, 0.23, log.InputCost+log.CacheReadCost+log.OutputCost, 1e-10)
}
