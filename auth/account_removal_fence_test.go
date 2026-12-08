package auth

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRemovedSIWCAccountCannotReturnThroughCompletion(t *testing.T) {
	for _, batch := range []bool{false, true} {
		t.Run(fmt.Sprintf("batch_%v", batch), func(t *testing.T) {
			s, a := agentStoreFixture(t, 2, 2)
			s.SetFastSchedulerEnabled(true)
			s.rebuildFastScheduler()
			lease, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "old-request", "", "model")
			require.NoError(t, err)
			require.NoError(t, s.db.SoftDeleteAccount(t.Context(), a.ID()))
			if batch {
				s.RemoveAccounts([]int64{a.ID()})
			} else {
				s.RemoveAccount(a.ID())
			}
			require.Nil(t, s.FindByID(a.ID()))
			lease.Close() // A real in-flight completion publishes a scheduler update.
			picked := s.getFastScheduler().Acquire()
			if picked != nil {
				s.Release(picked)
				t.Fatalf("deleted account %d returned to indexed scheduling after child completion", picked.ID())
			}
			late, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "new-request", "", "model")
			if late != nil {
				late.Close()
			}
			require.Error(t, err, "a stale parent pointer must not acquire another child")
			require.False(t, reserveOccupiedAccountSlot(a, 10), "stale scheduler snapshots must not reserve slots")
			require.Error(t, s.refreshAccount(t.Context(), a), "queued background refresh must stop before network I/O")
			require.NoError(t, s.db.RestoreAccount(t.Context(), a.ID()))
			require.NoError(t, s.LoadAccountByID(t.Context(), a.ID()))
			restored := s.FindByID(a.ID())
			require.NotNil(t, restored)
			require.NotSame(t, a, restored)
			// A late callback from the old lifetime must neither replace nor
			// remove the newly restored object with the same database ID.
			s.getFastScheduler().Update(a)
			s.getFastScheduler().UpdateMany([]*Account{a})
			picked = s.getFastScheduler().Acquire()
			require.Same(t, restored, picked)
			s.Release(picked)
		})
	}
}
