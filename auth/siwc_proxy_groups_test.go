package auth

import (
	"fmt"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func enableSIWCChildPools(t *testing.T, db *database.DB, pools ...string) {
	t.Helper()
	for _, pool := range pools {
		_, err := db.UpdateSIWCProxyPoolSettings(t.Context(), pool, new(true), nil)
		require.NoError(t, err)
	}
}

func TestSIWCReassignmentReplicasPreserveLiveAndStickyExits(t *testing.T) {
	store, account := agentStoreFixture(t, 8)
	ctx := WithSIWCRegistration(t.Context(), "agent-0")
	const pool = database.ProxyPoolNormal
	_, err := store.db.UpdateSIWCProxyPoolSettings(ctx, pool, new(true), new(1))
	require.NoError(t, err)
	for i := range 3 {
		_, err := store.db.InsertProxy(ctx, fmt.Sprintf("http://reassign-%d.test:80", i), "exit", pool)
		require.NoError(t, err)
	}
	require.NoError(t, store.ReloadSIWCProxyPoolSettings(ctx, pool))
	replica := NewStore(store.db, nil, &database.SystemSettings{MaxConcurrency: 8})
	t.Cleanup(replica.Stop)
	require.NoError(t, replica.ReloadSIWCProxyPoolSettings(ctx, pool))
	require.NoError(t, replica.LoadAccountByID(ctx, account.ID()))
	acquire := func(s *Store, session string) *SIWCAgentLease {
		l, err := s.AcquireSIWCAgent(ctx, s.FindByID(account.ID()), "owner", session, "", "model")
		require.NoError(t, err)
		require.NotNil(t, l)
		t.Cleanup(l.Close)
		return l
	}
	live := acquire(replica, "existing")
	old := live.proxyID
	watermark, err := store.db.SchedulerOutboxHighWatermark(ctx)
	require.NoError(t, err)
	first, err := store.ReassignSIWCAgentProxies(ctx, "agent-0", pool, []int64{old})
	require.NoError(t, err)
	require.True(t, first.Changed)
	stale, err := replica.ReassignSIWCAgentProxies(ctx, "agent-0", pool, []int64{old})
	require.NoError(t, err)
	require.True(t, stale.Stale)
	require.Equal(t, first.IDs, stale.IDs)
	events, err := store.db.ListSchedulerOutboxEventsAfter(ctx, watermark, 100)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	require.NoError(t, replica.applySchedulerOutboxBatch(ctx, events))
	require.Equal(t, old, live.proxyID)
	require.Equal(t, old, acquire(replica, "existing").proxyID)
	require.Equal(t, first.IDs[0], acquire(replica, "new").proxyID)
	second, err := store.ReassignSIWCAgentProxies(ctx, "agent-0", pool, first.IDs)
	require.NoError(t, err)
	require.True(t, second.Changed)
	// Reprocessing the first event must load the most recent committed group.
	require.NoError(t, replica.applySchedulerOutboxBatch(ctx, events))
	require.Equal(t, second.IDs[0], acquire(replica, "later").proxyID)
}

func TestSIWCProxyGroupsAutoAssignStickyBalanceAndFailure(t *testing.T) {
	s, a := agentStoreFixture(t, 30)
	enableSIWCChildPools(t, s.db, database.ProxyPoolNormal, database.ProxyPoolLocal)
	for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
		for i := 0; i < 7; i++ {
			_, err := s.db.InsertProxy(t.Context(), fmt.Sprintf("http://%s-%d.test:80", pool, i), "exit", pool)
			require.NoError(t, err)
		}
	}
	require.NoError(t, s.db.SetLocalProxyPoolEnabled(t.Context(), true))
	require.NoError(t, s.ReloadProxyPool())
	require.NoError(t, s.SetProxyPoolEnabled(true))
	rows, _ := a.SIWCAgentSnapshots()
	require.Len(t, rows[0].ProxyIDs, 5)
	require.Len(t, rows[0].LocalProxyIDs, 5)
	ctx := WithSIWCRegistration(t.Context(), "agent-0")
	acquire := func(session, previous, model string) *SIWCAgentLease {
		l, err := s.AcquireSIWCAgent(ctx, a, "owner", session, previous, model)
		require.NoError(t, err)
		t.Cleanup(l.Close)
		return l
	}
	var leases []*SIWCAgentLease
	normal, local := map[int64]int{}, map[int64]int{}
	for i := 0; i < 10; i++ {
		l := acquire(fmt.Sprint("session-", i), "", "model")
		leases = append(leases, l)
		normal[l.proxyID]++
		local[l.localProxyID]++
	}
	require.Len(t, normal, 5)
	require.Len(t, local, 5)
	for _, n := range normal {
		require.Equal(t, 2, n)
	}
	for _, n := range local {
		require.Equal(t, 2, n)
	}
	sticky := acquire("session-0", "", "other-model")
	require.Equal(t, leases[0].proxyID, sticky.proxyID)
	require.Equal(t, leases[0].localProxyID, sticky.localProxyID)
	sticky.Completed("owner", "resp-sticky")
	sticky.Close()
	prior := acquire("", "resp-sticky", "model")
	require.Equal(t, leases[0].proxyID, prior.proxyID)
	prior.Close()
	for _, l := range leases {
		l.Close()
	}
	p := a.siwcPool()
	p.mu.Lock()
	require.Empty(t, p.agents[0].normalProxyInflight)
	require.Empty(t, p.agents[0].localProxyInflight)
	p.mu.Unlock()
	// Shrinking only affects new sessions; a live session retains its healthy exit.
	old := leases[4].proxyID
	require.NoError(t, s.db.SetSIWCProxyExitCount(t.Context(), database.ProxyPoolNormal, 2))
	require.NoError(t, s.ReloadProxyPool())
	rows, _ = a.SIWCAgentSnapshots()
	require.Len(t, rows[0].ProxyIDs, 2)
	require.Len(t, rows[0].LocalProxyIDs, 5)
	reused := acquire("session-4", "", "model")
	require.Equal(t, old, reused.proxyID)
	reused.Close()
	fresh := acquire("fresh-after-shrink", "", "model")
	require.Contains(t, rows[0].ProxyIDs, fresh.proxyID)
	fresh.Close()
	enabled := false
	require.NoError(t, s.db.UpdateProxy(t.Context(), old, nil, nil, &enabled))
	require.NoError(t, s.ReloadProxyPool())
	recovered := acquire("session-4", "", "model")
	require.NotEqual(t, old, recovered.proxyID)
	require.Positive(t, recovered.proxyID)
	recovered.Close()
	// A grant imported while the pools are enabled receives bindings on loading.
	v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_new", Subject: "same-subject", Email: "same@example.test", AccessToken: "at-new", RefreshToken: "rt-new", ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
	fields, err := SIWCCredentialFields(v)
	require.NoError(t, err)
	_, _, _, err = s.db.SaveNewSIWCAuthorization(t.Context(), &database.SIWCRecord{ID: "new-grant", ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}, a.ID())
	require.NoError(t, err)
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	rows, _ = a.SIWCAgentSnapshots()
	for _, row := range rows {
		require.Len(t, row.ProxyIDs, 2)
		require.Len(t, row.LocalProxyIDs, 5)
	}
	require.NoError(t, s.db.SetLocalProxyPoolEnabled(t.Context(), false))
	require.NoError(t, s.ReloadLocalProxyPool())
	s.SetModelProxyEnabled(false)
	l := acquire("independent-local", "", "model")
	independent, err := s.ResolveSIWCAgentProxyRoutes(WithSIWCAgentLease(ctx, l), a, "").ModelURL()
	require.NoError(t, err)
	require.Contains(t, independent, "http://local-")
	l.Close()
	_, err = s.db.UpdateSIWCProxyPoolSettings(ctx, database.ProxyPoolLocal, new(false), nil)
	require.NoError(t, err)
	require.NoError(t, s.ReloadSIWCProxyPoolSettings(ctx, database.ProxyPoolLocal))
	l = acquire("direct-local-off", "", "model")
	routes := s.ResolveSIWCAgentProxyRoutes(WithSIWCAgentLease(ctx, l), a, "")
	url, err := routes.ModelURL()
	require.NoError(t, err)
	require.Empty(t, url)
	l.Close()
}

func TestSIWCProxyGroupsInsufficientNodesAndNoHealthyPinnedFallback(t *testing.T) {
	s, a := agentStoreFixture(t, 4)
	enableSIWCChildPools(t, s.db, database.ProxyPoolNormal)
	id, err := s.db.InsertProxy(t.Context(), "http://only-exit.test:80", "only")
	require.NoError(t, err)
	require.NoError(t, s.ReloadProxyPool())
	require.NoError(t, s.SetProxyPoolEnabled(true))
	rows, _ := a.SIWCAgentSnapshots()
	require.Equal(t, []int64{id}, rows[0].ProxyIDs)
	ctx := WithSIWCRegistration(t.Context(), "agent-0")
	l, err := s.AcquireSIWCAgent(ctx, a, "owner", "pinned", "", "model")
	require.NoError(t, err)
	require.Equal(t, id, l.proxyID)
	l.Close()
	enabled := false
	require.NoError(t, s.db.UpdateProxy(ctx, id, nil, nil, &enabled))
	require.NoError(t, s.ReloadProxyPool())
	l, err = s.AcquireSIWCAgent(ctx, a, "owner", "pinned", "", "model")
	require.NoError(t, err)
	defer l.Close()
	_, err = s.ResolveSIWCAgentProxyRoutes(WithSIWCAgentLease(ctx, l), a, "http://parent.test:80").ModelURL()
	require.Error(t, err, "a failed sticky group must not silently use another parent exit")
}

func TestSIWCChildPoolOutboxAndSavedAutoExits(t *testing.T) {
	s, a := agentStoreFixture(t, 4)
	ctx := WithSIWCRegistration(t.Context(), "agent-0")
	for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
		for i := 0; i < 2; i++ {
			_, err := s.db.InsertProxy(ctx, fmt.Sprintf("http://%s-%d.test:80", pool, i), "exit", pool)
			require.NoError(t, err)
		}
	}
	require.NoError(t, s.ReloadProxyPool())
	require.NoError(t, s.SetProxyPoolEnabled(true))
	replica := NewStore(s.db, nil, &database.SystemSettings{ProxyPoolEnabled: true, MaxConcurrency: 4})
	t.Cleanup(replica.Stop)
	watermark, err := s.db.SchedulerOutboxHighWatermark(ctx)
	require.NoError(t, err)
	for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
		_, err := s.db.UpdateSIWCProxyPoolSettings(ctx, pool, new(true), nil)
		require.NoError(t, err)
		require.NoError(t, s.ReloadSIWCProxyPoolSettings(ctx, pool))
	}
	events, err := s.db.ListSchedulerOutboxEventsAfter(ctx, watermark, 100)
	require.NoError(t, err)
	require.NoError(t, replica.applySchedulerOutboxBatch(ctx, events))
	for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
		require.True(t, replica.SIWCChildProxyPoolEnabled(pool))
	}
	require.True(t, replica.ProxyPoolEnabledSnapshot(database.ProxyPoolNormal))
	require.False(t, replica.ProxyPoolEnabledSnapshot(database.ProxyPoolLocal))
	saved, err := s.db.ListSIWCAgents(ctx, a.ID())
	require.NoError(t, err)
	require.Len(t, saved[0].Settings.ProxyIDs, 2)
	lease, err := s.AcquireSIWCAgent(ctx, a, "owner", "pinned", "", "model")
	require.NoError(t, err)
	defer lease.Close()
	routes := s.ResolveSIWCAgentProxyRoutes(WithSIWCAgentLease(ctx, lease), a, "")
	require.Positive(t, routes.Normal.ProxyID)
	_, err = s.db.UpdateSIWCProxyPoolSettings(ctx, database.ProxyPoolNormal, new(false), new(1))
	require.NoError(t, err)
	require.NoError(t, s.ReloadSIWCProxyPoolSettings(ctx, database.ProxyPoolNormal))
	// Even a previously scheduled allocation must leave saved groups intact.
	changes, err := s.db.ReconcileSIWCProxyGroups(ctx, database.SIWCProxyGroupOptions{Pool: database.ProxyPoolNormal})
	require.NoError(t, err)
	require.Empty(t, changes)
	current, err := s.db.ListSIWCAgents(ctx, a.ID())
	require.NoError(t, err)
	require.Equal(t, saved[0].Settings.ProxyIDs, current[0].Settings.ProxyIDs)
	require.Equal(t, routes, s.ResolveSIWCAgentProxyRoutes(WithSIWCAgentProxyRoutes(ctx, routes), a, ""))
	next, err := s.AcquireSIWCAgent(ctx, a, "owner", "pinned", "", "model")
	require.NoError(t, err)
	defer next.Close()
	require.Zero(t, next.proxyID)
	require.Equal(t, lease.localProxyID, next.localProxyID)
	next.Completed("owner", "response-on-parent")
	_, err = s.db.UpdateSIWCProxyPoolSettings(ctx, database.ProxyPoolNormal, new(true), new(2))
	require.NoError(t, err)
	require.NoError(t, s.ReloadSIWCProxyPoolSettings(ctx, database.ProxyPoolNormal))
	current, err = s.db.ListSIWCAgents(ctx, a.ID())
	require.NoError(t, err)
	require.Equal(t, saved[0].Settings.ProxyIDs, current[0].Settings.ProxyIDs)
	resumed, err := s.AcquireSIWCAgent(ctx, a, "owner", "", "response-on-parent", "model")
	require.NoError(t, err)
	defer resumed.Close()
	require.Equal(t, lease.proxyID, resumed.proxyID)
	require.Equal(t, lease.localProxyID, resumed.localProxyID)
}

func BenchmarkSIWCProxyGroupSelection(b *testing.B) {
	for _, size := range []int{50, 5000} {
		for _, sticky := range []bool{false, true} {
			b.Run(fmt.Sprintf("nodes_%d_sticky_%t", size, sticky), func(b *testing.B) {
				nodes := make(map[int64]LocalProxyRoute, size)
				for i := 1; i <= size; i++ {
					nodes[int64(i)] = LocalProxyRoute{ProxyID: int64(i), Usable: true}
				}
				ids := []int64{1, 2, 3, 4, 5}
				occupied := map[int64]int{1: 3, 2: 1, 3: 1, 4: 2, 5: 0}
				var pinned int64
				if sticky {
					pinned = 3
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					_ = selectSIWCProxyExit(ids, pinned, nodes, occupied, uint64(i))
				}
			})
		}
	}
}
