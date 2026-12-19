package auth

import (
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestProxyPoolViewDoesNotWaitForSchedulerLock(t *testing.T) {
	db := newProxyPoolReloadTestDB(t)
	s := NewStore(db, nil, nil)
	t.Cleanup(s.Stop)
	require.NoError(t, s.SetProxyPoolEnabled(true))
	require.NoError(t, db.SetLocalProxyPoolEnabled(t.Context(), true))
	require.NoError(t, s.ReloadProxyPool())
	s.SetModelProxyEnabled(false)
	s.mu.Lock()
	finished := make(chan [3]bool, 1)
	go func() {
		finished <- [3]bool{s.ProxyPoolEnabledSnapshot(database.ProxyPoolNormal), s.ProxyPoolEnabledSnapshot(database.ProxyPoolLocal), s.ModelProxyEnabled()}
	}()
	var got [3]bool
	blocked := false
	select {
	case got = <-finished:
	case <-time.After(time.Second):
		blocked = true
	}
	s.mu.Unlock()
	require.False(t, blocked, "proxy list switches must not wait on account selection")
	require.Equal(t, [3]bool{true, true, false}, got)
	require.NoError(t, s.SetProxyPoolEnabled(false))
	require.False(t, s.ProxyPoolEnabledSnapshot(database.ProxyPoolNormal))
}
