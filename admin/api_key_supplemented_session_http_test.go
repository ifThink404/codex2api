package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestAPIKeySupplementedSessionHTTPPersistsAndDefaultsOff(t *testing.T) {
	db := newTestAdminDB(t)
	h := &Handler{db: db}
	rec := callModelRequestKeyMutation(t, h, http.MethodPost, 0, map[string]any{
		"name": "Transport preference", "key": "sk-local-transport-preference-test",
	})
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var created createAPIKeyResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	ctx := context.Background()
	row, err := db.GetAPIKeyByID(ctx, created.ID)
	require.NoError(t, err)
	require.False(t, row.Limits.SupplementedSessionHTTP)
	for _, enabled := range []bool{true, false} {
		limits := database.APIKeyLimits{SupplementedSessionHTTP: enabled, RPM: 17}
		rec = callModelRequestKeyMutation(t, h, http.MethodPatch, created.ID, map[string]any{"limits": limits})
		require.Equal(t, 200, rec.Code, rec.Body.String())
		row, err = db.GetAPIKeyByValue(ctx, "sk-local-transport-preference-test")
		require.NoError(t, err)
		require.Equal(t, enabled, row.Limits.SupplementedSessionHTTP)
		require.Equal(t, 17, row.Limits.RPM)
		rec = callModelRequestKeyMutation(t, h, http.MethodPatch, created.ID, map[string]any{"name": "Renamed"})
		require.Equal(t, 200, rec.Code, rec.Body.String())
		rows, err := db.ListAPIKeys(ctx)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		require.Equal(t, enabled, rows[0].Limits.SupplementedSessionHTTP, "rename and list must preserve the preference")
	}
	require.False(t, (database.APIKeyLimits{SupplementedSessionHTTP: true}).IsZero())
	require.True(t, (database.APIKeyLimits{}).IsZero())
}
