package admin

import (
	"reflect"
	"testing"

	"github.com/codex2api/database"
)

func TestModelPricingManagementKeysKeepsIndependentAlias(t *testing.T) {
	got := modelPricingManagementKeys([]string{
		"gpt-5.4",
		"codex-auto-review",
		"gpt-5.4-openai-compact",
	})
	want := []string{"gpt-5.4", "codex-auto-review"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("modelPricingManagementKeys() = %v, want %v", got, want)
	}
}

func TestModelPricingManagementKeysPreservesExistingCustomEffort(t *testing.T) {
	database.SetModelPricingOverrides(map[string]database.ModelPricingOverride{
		"gpt-6.1-sol(high)":   {Source: database.ModelPricingSourceCustom, Output: 99},
		"gpt-6.1-terra(high)": {Source: database.ModelPricingSourceCustom, Output: 98},
	})
	t.Cleanup(func() { database.SetModelPricingOverrides(nil) })
	for _, base := range []string{"gpt-6.1-sol", "gpt-6.1-terra"} {
		got := modelPricingManagementKeys([]string{base, base + "(high)", base + "-low"})
		if !reflect.DeepEqual(got, []string{base, base + "(high)"}) {
			t.Fatalf("custom effort price hidden: %v", got)
		}
	}
}
