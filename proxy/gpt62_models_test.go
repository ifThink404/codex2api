package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestGPT62ModelCatalogAvailableWithoutSyncAndRespectsDisabledModels(t *testing.T) {
	ctx := context.Background()
	db := newTestModelRegistryDB(t)
	for _, store := range []*database.DB{nil, db} {
		catalog, err := ListModelCatalog(ctx, store)
		require.NoError(t, err)
		for _, model := range []string{"gpt-6.2-astra", "gpt-6.2-sol"} {
			require.Contains(t, catalog.Models, model)
			body := []byte(fmt.Sprintf(`{"model":%q,"input":"hello","reasoning":{"effort":"max"}}`, model))
			result := api.ValidateResponsesAPIRequest(body, catalog.Models)
			require.True(t, result.Valid, "%s: %v", model, result.Errors)
			for _, info := range catalog.Items {
				if info.ID == model {
					require.Equal(t, ModelCategoryCodex, info.Category)
					require.True(t, info.Enabled)
					require.True(t, info.APIKeyAuthAvailable)
				}
			}
		}
	}
	require.NoError(t, db.UpsertModelRegistryRows(ctx, []database.ModelRegistryRow{{
		ID: "gpt-6.2-sol", Enabled: false, Category: ModelCategoryCodex, Source: "manual", APIKeyAuthAvailable: true,
	}}))
	catalog, err := ListModelCatalog(ctx, db)
	require.NoError(t, err)
	require.NotContains(t, catalog.Models, "gpt-6.2-sol")
	require.Contains(t, catalog.Models, "gpt-6.2-astra")
}

func TestGPT62DiscoveryAndReasoningAliases(t *testing.T) {
	models, skipped := ParseOfficialCodexModelIDs(`<div data-model-slug="gpt-6.2-astra"></div><div data-model-slug="gpt-6.2-sol"></div>`)
	require.ElementsMatch(t, []string{"gpt-6.2-astra", "gpt-6.2-sol"}, models)
	require.Empty(t, skipped)
	for _, model := range models {
		require.Equal(t, "max", normalizeReasoningEffortForModel("max", model))
		require.Equal(t, model+"(max)", ReasoningEffortModelAlias(model, "max"))
		require.Equal(t, model, canonicalizeCodexModel(model, SupportedModels))
	}
}

func TestGPT62SIWCControlsAcrossHTTPAndWebSocket(t *testing.T) {
	for _, model := range []string{"gpt-6.2-astra", "gpt-6.2-sol"} {
		for _, ws := range []bool{false, true} {
			for _, effort := range []string{"none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra"} {
				t.Run(fmt.Sprintf("%s/%s/ws=%t", model, effort, ws), func(t *testing.T) {
					body := []byte(fmt.Sprintf(`{"model":%q,"input":[{"type":"function_call_output","call_id":"call-1","output":{"reasoning":{"effort":"none"},"content":"keep tool content"}}],"reasoning":{"effort":%q},"service_tier":"ultrafast","prompt_cache_key":"stable-session"}`, model, effort))
					out, diag, err := prepareSIWCRequest(body, ws)
					require.NoError(t, err)
					want := effort
					if effort == "none" || effort == "minimal" {
						want = "low"
						require.Equal(t, effort, diag.ReasoningEffortOriginal)
						require.Equal(t, want, diag.ReasoningEffortEffective)
					} else {
						require.Empty(t, diag.ReasoningEffortOriginal)
					}
					require.Equal(t, model, gjson.GetBytes(out, "model").String())
					require.Equal(t, want, gjson.GetBytes(out, "reasoning.effort").String())
					require.Equal(t, "ultrafast", gjson.GetBytes(out, "service_tier").String())
					require.Equal(t, "stable-session", gjson.GetBytes(out, "prompt_cache_key").String())
					require.JSONEq(t, gjson.GetBytes(body, "input").Raw, gjson.GetBytes(out, "input").Raw)
				})
			}
		}
	}
}

func TestGPT62PublishedPricingMatchesRuntime(t *testing.T) {
	database.SetModelPricingOverrides(nil)
	t.Cleanup(func() { database.SetModelPricingOverrides(nil) })
	body, err := os.ReadFile("../pricing.json")
	require.NoError(t, err)
	var published map[string]database.ModelPricingOverride
	require.NoError(t, json.Unmarshal(body, &published))
	for model, expected := range map[string][6]float64{
		"gpt-6.2-astra": {8, 0.4, 40, 16, 0.8, 60},
		"gpt-6.2-sol":   {2, 0.1, 10, 4, 0.2, 15},
	} {
		p, ok := published[model]
		require.True(t, ok, model)
		require.Equal(t, expected, [6]float64{p.Input, p.CachedInput, p.Output, p.InputLong, p.CachedInputLong, p.OutputLong}, model)
		runtime := database.GetModelPricing(model)
		require.Equal(t, expected, [6]float64{runtime.InputPricePerMToken, runtime.CacheReadPricePerMToken, runtime.OutputPricePerMToken, runtime.LongInputPricePerMToken, runtime.LongCacheReadPricePerMToken, runtime.LongOutputPricePerMToken}, model)
	}
}

func TestGPT62OfficialPricingSyncKeepsDistinctRates(t *testing.T) {
	// Selected Standard price facts from the two official model pages,
	// expressed in the pricing feed's existing table format (USD per 1M).
	body := []byte(`### Standard pricing data

| Model | Short context input | Short context cached input | Short context cache writes | Short context output | Long context input | Long context cached input | Long context cache writes | Long context output |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| gpt-6.2-astra | $8.00 | $0.40 | $10.00 | $40.00 | $16.00 | $0.80 | $20.00 | $60.00 |
| gpt-6.2-sol | $2.00 | $0.10 | $2.50 | $10.00 | $4.00 | $0.20 | $5.00 | $15.00 |
`)
	parsed, err := ParseOpenAIOfficialPricingMarkdown(body)
	require.NoError(t, err)
	require.Len(t, parsed, 2)
	require.Equal(t, 8.0, parsed["gpt-6.2-astra"].Input)
	require.Equal(t, 0.4, parsed["gpt-6.2-astra"].CachedInput)
	require.Equal(t, 60.0, parsed["gpt-6.2-astra"].OutputLong)
	require.Equal(t, 2.0, parsed["gpt-6.2-sol"].Input)
	require.Equal(t, 0.1, parsed["gpt-6.2-sol"].CachedInput)
	require.Equal(t, 15.0, parsed["gpt-6.2-sol"].OutputLong)
}
