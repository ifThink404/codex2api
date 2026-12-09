package admin

import (
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCImportConcurrencyInheritance(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		name := "inherit"
		if explicit {
			name = "exported_override"
		}
		t.Run(name, func(t *testing.T) {
			h := newSIWCImportHandler(t)
			h.store.SetMaxConcurrency(6)
			fields := siwcImportFields(t, "oaiapp_concurrency", "concurrency@example.test")
			if explicit {
				fields["agent_settings"] = map[string]any{"enabled": true, "concurrency": 1}
			}
			result := importSIWCFiles(t, h, "json", nil, fields)
			require.Zero(t, result.Failed)
			require.Len(t, result.CreatedIDs, 1)
			account := h.store.FindByID(result.CreatedIDs[0])
			require.NotNil(t, account)
			pending, _ := account.SIWCAgentSnapshots()
			require.Len(t, pending, 1)
			require.True(t, pending[0].WarmupPending)
			require.True(t, pending[0].WarmupUntil.IsZero())
			require.Equal(t, 3, pending[0].Limit, "new imports use the shared warmup cap")
			records, err := h.db.ListSIWCAgents(t.Context(), account.ID())
			require.NoError(t, err)
			_, err = h.db.SaveSIWCAgentWarmup(t.Context(), account.ID(), records[0].Record.ID, database.SIWCAgentWarmupState{FirstUsedAtMS: time.Now().Add(-time.Hour).UnixMilli(), UntilMS: time.Now().Add(-time.Minute).UnixMilli()})
			require.NoError(t, err)
			require.NoError(t, h.store.ReloadSIWCAccount(t.Context(), account.ID()))
			for _, limit := range []int{6, 12} {
				h.store.SetMaxConcurrency(limit)
				agents, _ := account.SIWCAgentSnapshots()
				require.Len(t, agents, 1)
				require.EqualValues(t, limit, account.BaseConcurrencyEffective)
				require.EqualValues(t, 9*limit, agents[0].Limit, "legacy imported override must not limit the child")
				t.Logf("global=%d base=%d parent_effective=%d child_limit=%d", limit, account.BaseConcurrencyEffective, account.GetSIWCDefaultConcurrencyLimit(), agents[0].Limit)
			}
		})
	}
}
