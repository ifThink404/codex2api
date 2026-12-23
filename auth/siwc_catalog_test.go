package auth

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCCatalogModelsUnionAndScopes(t *testing.T) {
	s, a := agentStoreFixture(t, 1, 1, 1)
	for id, settings := range map[string]database.SIWCAgentSettings{
		"agent-0": {Enabled: true, CatalogAt: "synced", Catalog: []string{"shared", "first", "hidden"}, Models: []string{"shared", "first"}},
		"agent-1": {Enabled: true, CatalogAt: "synced", Catalog: []string{"shared", "second", "other-route"}},
		"agent-2": {Enabled: false, CatalogAt: "synced", Catalog: []string{"disabled"}},
	} {
		require.NoError(t, s.db.UpdateSIWCAgent(t.Context(), a.ID(), id, settings))
	}
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	a.mu.Lock()
	a.SIWCModels = []string{"shared", "first", "second", "disabled"}
	a.mu.Unlock()
	require.Equal(t, []string{"first", "second", "shared"}, a.SIWCCatalogModels())
	require.True(t, a.ModelCatalogEligible())
	a.mu.Lock()
	a.Models = []string{"first", "outside-catalog"}
	a.mu.Unlock()
	require.Equal(t, []string{"first"}, a.SIWCCatalogModels(), "parent whitelist narrows child catalogs without granting new models")
}

func TestSIWCCatalogSurvivesTemporaryCooldownButHonorsDurableGates(t *testing.T) {
	s, a := agentStoreFixture(t, 1)
	require.NoError(t, s.db.PatchSIWCAgent(t.Context(), a.ID(), "agent-0", map[string]interface{}{
		"models": []string{"model"}, "model_catalog_updated_at": "synced",
	}))
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	p := a.siwcPool()
	p.mu.Lock()
	p.agents[0].cooldown = time.Now().Add(time.Minute)
	p.agents[0].inflight = 1
	p.total = 1
	p.mu.Unlock()
	require.False(t, a.SIWCSupportsModel("model"), "dispatch still honors cooldown")
	require.True(t, a.ModelCatalogEligible(), "temporary load must not empty discovery")
	require.Equal(t, []string{"model"}, a.SIWCCatalogModels())

	for _, field := range []*int32{&a.Disabled, &a.DispatchPaused} {
		atomic.StoreInt32(field, 1)
		require.False(t, a.ModelCatalogEligible())
		atomic.StoreInt32(field, 0)
	}
	for _, gate := range []struct {
		name  string
		apply func(*siwcAgent, bool)
	}{
		{"disabled", func(child *siwcAgent, on bool) { child.settings.Enabled = !on }},
		{"deleting", func(child *siwcAgent, on bool) { child.deleting = on }},
		{"revoked", func(child *siwcAgent, on bool) { child.credential.ReauthorizationRequired = on }},
	} {
		t.Run(gate.name, func(t *testing.T) {
			p.mu.Lock()
			gate.apply(p.agents[0], true)
			p.mu.Unlock()
			require.False(t, a.ModelCatalogEligible())
			require.Empty(t, a.SIWCCatalogModels())
			p.mu.Lock()
			gate.apply(p.agents[0], false)
			p.mu.Unlock()
		})
	}
	// Reading the catalog did not alter the cooldown, consume or release slots.
	p.mu.Lock()
	require.Equal(t, 1, p.total)
	require.Equal(t, 1, p.agents[0].inflight)
	require.True(t, p.agents[0].cooldown.After(time.Now()))
	p.mu.Unlock()
}

func TestSIWCCatalogLegacyFallbackNeverOverridesSyncedEmptyCatalog(t *testing.T) {
	_, a := agentStoreFixture(t, 1)
	a.mu.Lock()
	a.Models = []string{"legacy-model"}
	a.mu.Unlock()
	require.Equal(t, []string{"legacy-model"}, a.SIWCCatalogModels())
	p := a.siwcPool()
	p.mu.Lock()
	p.agents[0].settings.CatalogAt = "synced"
	p.mu.Unlock()
	require.Empty(t, a.SIWCCatalogModels(), "an empty synchronized catalog must not publish legacy or global models")

	legacy := &Account{UpstreamType: UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true,
		SIWCRegistrationID: "legacy", SIWCAccessToken: "synthetic", SIWCExpiresAt: time.Now().Add(time.Hour), Models: []string{"legacy-model"}}
	require.Equal(t, []string{"legacy-model"}, legacy.SIWCCatalogModels())
	legacy.SIWCGranted = false
	require.Empty(t, legacy.SIWCCatalogModels())
}
