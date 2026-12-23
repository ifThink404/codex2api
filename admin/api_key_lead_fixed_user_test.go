package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestAPIKeyLeadFixedUserModePersistsAndDefaultsOff(t *testing.T) {
	db := newTestAdminDB(t)
	h := &Handler{db: db}
	rec := callModelRequestKeyMutation(t, h, http.MethodPost, 0, map[string]any{
		"name": "Lead fixed user preference", "key": "sk-local-lead-fixed-user-preference-test",
	})
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var created createAPIKeyResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	ctx := context.Background()
	row, err := db.GetAPIKeyByID(ctx, created.ID)
	require.NoError(t, err)
	require.Empty(t, row.Limits.LeadFixedUserMode)
	require.Equal(t, database.LeadFixedUserModeOff, row.Limits.ResolveLeadFixedUserMode())

	for _, tc := range []struct {
		input string
		want  string
	}{
		{database.LeadFixedUserModeNonCodex, database.LeadFixedUserModeNonCodex},
		{database.LeadFixedUserModeAll, database.LeadFixedUserModeAll},
		{database.LeadFixedUserModeOff, database.LeadFixedUserModeOff},
		{"", database.LeadFixedUserModeOff},
		{" NON_CODEX ", database.LeadFixedUserModeNonCodex},
		{"third_party", database.LeadFixedUserModeNonCodex},
		{"unexpected", database.LeadFixedUserModeOff},
	} {
		rec = callModelRequestKeyMutation(t, h, http.MethodPatch, created.ID, map[string]any{
			"limits": map[string]any{"lead_fixed_user_mode": tc.input, "rpm": 31},
		})
		require.Equal(t, 200, rec.Code, rec.Body.String())
		row, err = db.GetAPIKeyByValue(ctx, "sk-local-lead-fixed-user-preference-test")
		require.NoError(t, err)
		require.Equal(t, tc.want, row.Limits.ResolveLeadFixedUserMode())
		require.Equal(t, 31, row.Limits.RPM)

		rec = callModelRequestKeyMutation(t, h, http.MethodPatch, created.ID, map[string]any{"name": "Renamed lead fixed user"})
		require.Equal(t, 200, rec.Code, rec.Body.String())
		rows, err := db.ListAPIKeys(ctx)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		require.Equal(t, tc.want, rows[0].Limits.ResolveLeadFixedUserMode(), "rename and list must preserve lead_fixed_user_mode")
	}

	require.True(t, (database.APIKeyLimits{}).IsZero())
	require.True(t, (database.APIKeyLimits{LeadFixedUserMode: ""}).IsZero())
	require.True(t, (database.APIKeyLimits{LeadFixedUserMode: "off"}).IsZero())
	require.False(t, (database.APIKeyLimits{LeadFixedUserMode: "non_codex"}).IsZero())
	require.False(t, (database.APIKeyLimits{LeadFixedUserMode: "all"}).IsZero())

	raw, err := json.Marshal(database.APIKeyLimits{LeadFixedUserMode: "non_codex"})
	require.NoError(t, err)
	require.JSONEq(t, `{"lead_fixed_user_mode":"non_codex"}`, string(raw))
	var decoded database.APIKeyLimits
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, database.LeadFixedUserModeNonCodex, decoded.ResolveLeadFixedUserMode())
}

func TestSanitizeAPIKeyLimitsKeepsLeadFixedUserMode(t *testing.T) {
	got := sanitizeAPIKeyLimits(database.APIKeyLimits{LeadFixedUserMode: " NON_CODEX "})
	require.Equal(t, database.LeadFixedUserModeNonCodex, got.LeadFixedUserMode)

	legacy := sanitizeAPIKeyLimits(database.APIKeyLimits{LeadFixedUserMode: "third_party"})
	require.Equal(t, database.LeadFixedUserModeNonCodex, legacy.LeadFixedUserMode)

	all := sanitizeAPIKeyLimits(database.APIKeyLimits{LeadFixedUserMode: "All"})
	require.Equal(t, database.LeadFixedUserModeAll, all.LeadFixedUserMode)

	fallback := sanitizeAPIKeyLimits(database.APIKeyLimits{LeadFixedUserMode: "unexpected"})
	require.Equal(t, database.LeadFixedUserModeOff, fallback.LeadFixedUserMode)
	require.Equal(t, database.LeadFixedUserModeOff, sanitizeAPIKeyLimits(database.APIKeyLimits{}).LeadFixedUserMode)
}
