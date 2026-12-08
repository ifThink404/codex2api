package auth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRootBindingDiagnosticDoesNotReviveExpiredHints(t *testing.T) {
	store, owner := newSessionCapacityTestStore(5)
	now := time.Now()
	store.sessionMu.Lock()
	store.sessionBindings = map[string]sessionAffinity{
		"active":  {accountID: owner.ID(), expiresAt: now.Add(time.Minute)},
		"expired": {accountID: owner.ID(), expiresAt: now.Add(-time.Second)},
	}
	store.sessionMu.Unlock()
	for _, key := range []string{"active", "expired", "missing"} {
		id, status := store.RootBindingDiagnostic(key, now)
		require.Equal(t, key, status)
		if key == "missing" {
			require.Zero(t, id)
		} else {
			require.Equal(t, owner.ID(), id)
		}
	}
	store.sessionMu.RLock()
	expires := store.sessionBindings["expired"].expiresAt
	store.sessionMu.RUnlock()
	require.Equal(t, now.Add(-time.Second), expires)
}
