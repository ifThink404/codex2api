package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCImportRecoversDeletedParentBindings(t *testing.T) {
	for _, existingParent := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing_parent_%v", existingParent), func(t *testing.T) {
			h := newSIWCImportHandler(t)
			ctx := context.Background()
			documents := []any{map[string]any{"email": "reimport@example.test", "access_token": "native-at", "refresh_token": "native-rt"}}
			for i := 0; i < 9; i++ {
				documents = append(documents, siwcImportFields(t, fmt.Sprintf("oaiapp_reimport_%d", i), "reimport@example.test"))
			}
			first := importSIWCFiles(t, h, "json", nil, documents...)
			require.Zero(t, first.Failed, first.Warning)
			require.Len(t, first.CreatedIDs, 1)
			oldID := first.CreatedIDs[0]
			require.NoError(t, h.deleteAccountByID(ctx, oldID))
			var replacementID int64
			if existingParent {
				result := importSIWCFiles(t, h, "json", nil, documents[0])
				require.Len(t, result.CreatedIDs, 1)
				replacementID = result.CreatedIDs[0]
			}
			result := importSIWCFiles(t, h, "json", nil, documents...)
			t.Logf("reimport total=%d added=%d updated=%d skipped=%d failed=%d", result.Total, result.Success, result.Updated, result.Duplicate, result.Failed)
			require.Zero(t, result.Failed, result.Warning)
			rows, err := h.db.ListActive(ctx)
			require.NoError(t, err)
			require.Len(t, rows, 1)
			require.NotEqual(t, oldID, rows[0].ID)
			if replacementID != 0 {
				require.Equal(t, replacementID, rows[0].ID)
			}
			agents, err := h.db.ListSIWCAgents(ctx, rows[0].ID)
			require.NoError(t, err)
			require.Len(t, agents, 9)
			old, err := h.db.GetAccountByIDIncludingDeleted(ctx, oldID)
			require.NoError(t, err)
			require.Equal(t, "deleted", old.Status)
			require.Empty(t, old.GetCredential("siwc_registration_id"))
			repeat := importSIWCFiles(t, h, "json", nil, documents...)
			require.Zero(t, repeat.Failed, repeat.Warning)
			require.Zero(t, repeat.Success)
			require.GreaterOrEqual(t, repeat.Duplicate, 9)
		})
	}
}

// Opt-in reproduction with an administrator's export. Replace all identity and
// token material in memory before exercising the offline import handler.
func TestSIWCImportExportFixtureAfterDelete(t *testing.T) {
	dir := os.Getenv("SIWC_IMPORT_REPRO_DIR")
	if dir == "" {
		t.Skip("set SIWC_IMPORT_REPRO_DIR to an exported account folder")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	require.NoError(t, err)
	require.Len(t, files, 10)
	documents := make([]any, 0, len(files))
	for i, path := range files {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var fields map[string]any
		require.NoError(t, json.Unmarshal(raw, &fields))
		fields["email"] = "export-fixture@example.test"
		for _, key := range []string{"access_token", "refresh_token", "id_token", "id_token_nonce", "account_id", "session_token"} {
			if _, exists := fields[key]; exists {
				fields[key] = fmt.Sprintf("fixture-%d-%s", i, key)
			}
		}
		if fields["type"] == "chatgpt_siwc" {
			fields["client_id"] = fmt.Sprintf("oaiapp_fixture_%d", i)
			fields["subject"] = fmt.Sprintf("subject-fixture-%d", i)
		}
		documents = append(documents, fields)
	}
	h := newSIWCImportHandler(t)
	first := importSIWCFiles(t, h, "json", nil, documents...)
	require.Zero(t, first.Failed, first.Warning)
	require.Len(t, first.AccountIDs, 1)
	require.NoError(t, h.deleteAccountByID(t.Context(), first.AccountIDs[0]))
	result := importSIWCFiles(t, h, "json", nil, documents...)
	require.Zero(t, result.Failed, result.Warning)
	require.Len(t, result.AccountIDs, 1)
	agents, err := h.db.ListSIWCAgents(t.Context(), result.AccountIDs[0])
	require.NoError(t, err)
	require.Len(t, agents, 9)
	t.Logf("export files=%d imported=%d failed=%d active_children=%d", len(files), result.Total, result.Failed, len(agents))
}
