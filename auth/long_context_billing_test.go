package auth

import (
	"path/filepath"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestLongContextBillingSettingsOutboxReload(t *testing.T) {
	previous := database.LongContextBillingEnabled()
	t.Cleanup(func() { database.SetLongContextBillingEnabled(previous) })
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "billing-settings.db"))
	require.NoError(t, err)
	store := NewStore(db, nil, nil)
	t.Cleanup(func() { store.Stop(); _ = db.Close() })
	for _, enabled := range []bool{false, true} {
		require.NoError(t, db.UpdateLongContextBillingEnabled(t.Context(), enabled))
		// A second instance still has its old in-memory value before the event.
		database.SetLongContextBillingEnabled(!enabled)
		require.NoError(t, store.applySchedulerOutboxEvent(t.Context(), database.SchedulerOutboxEvent{EntityType: database.SchedulerEntitySettings, EntityID: 1}))
		require.Equal(t, enabled, database.LongContextBillingEnabled())
	}
}
