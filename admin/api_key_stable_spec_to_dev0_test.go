package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestAPIKeyStableSpecToDev0PersistsAndDefaultsOff(t *testing.T) {
	db := newTestAdminDB(t)
	h := &Handler{db: db}
	rec := callModelRequestKeyMutation(t, h, http.MethodPost, 0, map[string]any{
		"name": "Stable spec preference", "key": "sk-local-stable-spec-preference-test",
	})
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var created createAPIKeyResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	ctx := context.Background()
	row, err := db.GetAPIKeyByID(ctx, created.ID)
	require.NoError(t, err)
	require.False(t, row.Limits.StableSpecToDev0)

	for _, enabled := range []bool{true, false} {
		mode := database.StableSpecToDev0ModeStable
		if enabled {
			mode = database.StableSpecToDev0ModeAlways
		}
		rec = callModelRequestKeyMutation(t, h, http.MethodPatch, created.ID, map[string]any{
			"limits": map[string]any{"stable_spec_to_dev0": enabled, "stable_spec_to_dev0_mode": mode, "rpm": 23},
		})
		require.Equal(t, 200, rec.Code, rec.Body.String())
		row, err = db.GetAPIKeyByValue(ctx, "sk-local-stable-spec-preference-test")
		require.NoError(t, err)
		require.Equal(t, enabled, row.Limits.StableSpecToDev0)
		require.Equal(t, mode, row.Limits.ResolveStableSpecToDev0Mode())
		require.Equal(t, 23, row.Limits.RPM)

		rec = callModelRequestKeyMutation(t, h, http.MethodPatch, created.ID, map[string]any{"name": "Renamed stable spec"})
		require.Equal(t, 200, rec.Code, rec.Body.String())
		rows, err := db.ListAPIKeys(ctx)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		require.Equal(t, enabled, rows[0].Limits.StableSpecToDev0, "rename and list must preserve stable_spec_to_dev0")
		require.Equal(t, mode, rows[0].Limits.ResolveStableSpecToDev0Mode())
	}

	require.False(t, (database.APIKeyLimits{StableSpecToDev0: true}).IsZero())
	require.False(t, (database.APIKeyLimits{StableSpecToDev0Mode: "always"}).IsZero())
	require.True(t, (database.APIKeyLimits{StableSpecToDev0Mode: "stable"}).IsZero())
	require.True(t, (database.APIKeyLimits{}).IsZero())

	raw, err := json.Marshal(database.APIKeyLimits{StableSpecToDev0: true, StableSpecToDev0Mode: "always"})
	require.NoError(t, err)
	require.JSONEq(t, `{"stable_spec_to_dev0":true,"stable_spec_to_dev0_mode":"always"}`, string(raw))
	var decoded database.APIKeyLimits
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.True(t, decoded.StableSpecToDev0)
	require.Equal(t, database.StableSpecToDev0ModeAlways, decoded.ResolveStableSpecToDev0Mode())
}

func TestSanitizeAPIKeyLimitsKeepsStableSpecToDev0(t *testing.T) {
	got := sanitizeAPIKeyLimits(database.APIKeyLimits{StableSpecToDev0: true, StableSpecToDev0Mode: " ALWAYS "})
	require.True(t, got.StableSpecToDev0)
	require.Equal(t, database.StableSpecToDev0ModeAlways, got.StableSpecToDev0Mode)

	fallback := sanitizeAPIKeyLimits(database.APIKeyLimits{StableSpecToDev0: true, StableSpecToDev0Mode: "unexpected"})
	require.Equal(t, database.StableSpecToDev0ModeStable, fallback.StableSpecToDev0Mode)
	require.Equal(t, database.StableSpecToDev0ModeStable, (database.APIKeyLimits{}).ResolveStableSpecToDev0Mode())
	require.False(t, sanitizeAPIKeyLimits(database.APIKeyLimits{}).StableSpecToDev0)
}
