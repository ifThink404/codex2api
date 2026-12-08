package admin

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"

	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestSIWCPricingCatalogIncludesDisabledChildrenWithoutGrantingNativeAccess(t *testing.T) {
	h, router, parentID := siwcAccountRowsFixture(t)
	ctx := context.Background()
	require.NoError(t, h.db.PatchSIWCAgent(ctx, parentID, "row-agent-0", map[string]interface{}{
		"models":                   []string{"gpt-6.1-sol", "gpt-6.1-sol-high", "siwc-future-model"},
		"model_catalog_updated_at": "2026-10-10T00:00:00Z", "allowed_models": []string{"*"},
	}))
	require.NoError(t, h.db.PatchSIWCAgent(ctx, parentID, "row-agent-1", map[string]interface{}{
		"models":                   []string{"siwc-future-model", "gpt-5.6-cyber", "siwc-child-only"},
		"model_catalog_updated_at": "2026-10-10T00:00:00Z", "enabled": false,
	}))
	require.NoError(t, h.store.LoadAccountByID(ctx, parentID))
	account := h.store.FindByID(parentID)
	atomic.StoreInt32(&account.DispatchPaused, 1)
	// Simulate a catalog view with no loaded runtime accounts.
	h.store = nil
	for _, ids := range [][]string{h.codexPricingModelIDs(ctx), h.officialPricingModelIDs(ctx), h.modelPricingCatalogKeys(ctx)} {
		for _, model := range []string{"gpt-6.1-sol", "siwc-future-model", "gpt-5.6-cyber", "siwc-child-only"} {
			require.Contains(t, ids, model)
		}
		require.NotContains(t, ids, "*")
	}
	for _, model := range []string{"siwc-future-model", "siwc-child-only"} {
		require.NotContains(t, proxy.SupportedModelIDs(ctx, h.db), model, "billing discovery must not grant native Codex model access")
	}
	router.GET("/pricing", h.ListModelPricing)
	w := agentRowsRequest(router, "GET", "/pricing", "")
	require.Equal(t, 200, w.Code, w.Body.String())
	var body struct {
		Models []modelPricingRow `json:"models"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	rows := make(map[string]modelPricingRow)
	for _, row := range body.Models {
		require.NotContains(t, rows, row.Model, "canonical rows should be deduplicated")
		rows[row.Model] = row
	}
	require.NotContains(t, rows, "gpt-6.1-sol-high")
	require.Equal(t, 2.0, rows["gpt-6.1-sol"].Pricing.Input)
	require.Equal(t, 0.1, rows["gpt-6.1-sol"].Pricing.CachedInput)
	require.Equal(t, 12.5, rows["gpt-5.6-cyber"].Pricing.Input)
	require.Equal(t, "fallback", rows["siwc-future-model"].PricingWarning)
	require.Equal(t, "unverified", rows["gpt-6-terra"].PricingWarning)
	require.Equal(t, database.UpstreamChannelCodex, rows["siwc-child-only"].Channel)
	require.EqualValues(t, 1, atomic.LoadInt32(&account.DispatchPaused))
}
