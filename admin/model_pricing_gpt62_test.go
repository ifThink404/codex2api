package admin

import (
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestGPT62PricingManagementOrderAndAliases(t *testing.T) {
	database.SetModelPricingOverrides(nil)
	t.Cleanup(func() { database.SetModelPricingOverrides(nil) })
	keys := modelPricingManagementKeys([]string{"gpt-6-astra", "gpt-6.2-sol", "gpt-6.1-sol", "gpt-6.2-astra(max)", "gpt-6.2-sol-high", "gpt-6.2-astra"})
	sortModelKeysNewestFirst(keys)
	require.Equal(t, []string{"gpt-6.2-astra", "gpt-6.2-sol", "gpt-6-astra", "gpt-6.1-sol"}, keys)
	database.SetModelPricingOverrides(map[string]database.ModelPricingOverride{
		"gpt-6.2-astra(max)": {Source: database.ModelPricingSourceCustom, Output: 99},
	})
	keys = modelPricingManagementKeys([]string{"gpt-6.2-astra", "gpt-6.2-astra(max)"})
	require.Contains(t, keys, "gpt-6.2-astra(max)", "custom rates must remain editable")
}
