package database

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCPricingCatalogReadsLegacyWithoutCredentialsOrRuntime(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "pricing-catalog.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	ctx := t.Context()
	_, parent, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "old", ClientID: "client", Subject: "subject", Credentials: map[string]interface{}{"email": "pricing@example.test", "access_token": "at"}}, 0)
	require.NoError(t, err)
	require.NoError(t, db.UpdateCredentials(ctx, parent, map[string]interface{}{"siwc_registration_id": "old", "siwc_models_updated_at": "2026-10-10T00:00:00Z", "models": []string{"GPT-6.1-SOL", "legacy-catalog", "*", "bad model"}}))
	models, err := db.ListSIWCPricingModels(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"gpt-6.1-sol", "legacy-catalog"}, models)
	// A newly fetched empty catalog supersedes legacy parent values.
	require.NoError(t, db.PatchSIWCAgent(ctx, parent, "old", map[string]interface{}{"models": []string{}, "model_catalog_updated_at": "2026-10-11T00:00:00Z", "enabled": false}))
	models, err = db.ListSIWCPricingModels(ctx)
	require.NoError(t, err)
	require.Empty(t, models)
	require.NoError(t, db.PatchSIWCAgent(ctx, parent, "old", map[string]interface{}{"models": []string{"disabled-child-model"}}))
	models, err = db.ListSIWCPricingModels(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"disabled-child-model"}, models)
	_, err = db.conn.ExecContext(ctx, `UPDATE accounts SET status='deleted' WHERE id=$1`, parent)
	require.NoError(t, err)
	models, err = db.ListSIWCPricingModels(ctx)
	require.NoError(t, err)
	require.Empty(t, models)
}
