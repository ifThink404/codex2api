package proxy

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestCurrentOpenAIOfficialPricesKeepCyberIndependentAndMatchDefaults(t *testing.T) {
	database.SetModelPricingOverrides(nil)
	t.Cleanup(func() { database.SetModelPricingOverrides(nil) })
	body, err := os.ReadFile("testdata/openai-pricing-20261010.md")
	require.NoError(t, err)
	parsed, err := ParseOpenAIOfficialPricingMarkdown(body)
	require.NoError(t, err)
	require.Equal(t, 4.0, parsed["gpt-5.6-sol"].Input)
	require.Equal(t, 5.0, parsed["gpt-5.5"].Input, "Cyber table must not overwrite GPT-5.5")
	require.Equal(t, 12.5, parsed["gpt-5.6-cyber"].Input)
	require.Equal(t, 12.5, parsed["gpt-5.5-cyber"].Input)
	require.Zero(t, parsed["gpt-5.6-cyber"].InputLong)
	jsonBody, err := os.ReadFile("../pricing.json")
	require.NoError(t, err)
	var published map[string]database.ModelPricingOverride
	require.NoError(t, json.Unmarshal(jsonBody, &published))
	for _, model := range []string{"gpt-6.1-sol", "gpt-6-sol", "gpt-6-luna", "gpt-5.6-sol", "gpt-5.6-cyber", "gpt-5.5-cyber"} {
		want := parsed[model]
		p := database.GetModelPricing(model)
		require.Equal(t, want.Input, p.InputPricePerMToken, model)
		require.Equal(t, want.CachedInput, p.CacheReadPricePerMToken, model)
		require.Equal(t, want.Output, p.OutputPricePerMToken, model)
		require.Equal(t, want.InputLong, p.LongInputPricePerMToken, model)
		require.Equal(t, want.OutputLong, p.LongOutputPricePerMToken, model)
		require.Equal(t, want.CachedInputLong, p.LongCacheReadPricePerMToken, model)
		require.Equal(t, [6]float64{want.Input, want.CachedInput, want.Output, want.InputLong, want.CachedInputLong, want.OutputLong}, [6]float64{published[model].Input, published[model].CachedInput, published[model].Output, published[model].InputLong, published[model].CachedInputLong, published[model].OutputLong}, model)
	}
	for model, price := range parsed {
		parsed[model] = database.NormalizeModelPricingOverride(model, price)
	}
	database.SetModelPricingOverrides(parsed)
	longFast := database.CalculateCostBreakdown(300000, 1000, 50000, "gpt-6.1-sol-high", "fast")
	require.InDelta(t, 2.05, longFast.TotalCost, 1e-10)
	require.InDelta(t, longFast.TotalCost*3, database.CalculateCost(300000, 1000, 50000, "gpt-6.1-sol(high)", "ultrafast"), 1e-10, "Ultrafast bills 6x Standard")
	require.False(t, database.CalculateCostBreakdown(300000, 1000, 50000, "gpt-6-astra", "fast").LongContext)
	require.Contains(t, BuiltinModelIDs(), "gpt-6.1-sol")
}
