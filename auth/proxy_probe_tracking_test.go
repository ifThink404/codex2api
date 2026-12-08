package auth

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestProxyProbeTracking5000DedupAndNoRetest(t *testing.T) {
	h := &proxyProbeTracking{}
	rows := make([]*database.ProxyRow, 5000)
	for i := range rows {
		rows[i] = &database.ProxyRow{ID: int64(i + 1), URL: fmt.Sprintf("http://node-%d.test", i), Enabled: true, TestStatus: database.ProxyTestStatusUntested}
	}
	h.publish(database.ProxyPoolNormal, rows)
	var calls atomic.Int64
	h.callback.Store(&proxyProbeCallback{enqueue: func(ProxyProbeTarget) bool { calls.Add(1); return true }})
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for _, row := range rows {
				h.observe(database.ProxyPoolNormal, row.URL)
			}
		})
	}
	wg.Wait()
	require.EqualValues(t, 5000, calls.Load())
	// Repeated use of an already probed/queued node cannot cause another probe.
	for _, row := range rows {
		h.observe(database.ProxyPoolNormal, row.URL)
	}
	require.EqualValues(t, 5000, calls.Load())
	for i, row := range rows {
		row.ProbeCheckedAt = 1
		row.ProbeState = []string{"success", "error", "inconclusive"}[i%3]
	}
	restarted := &proxyProbeTracking{}
	restarted.publish(database.ProxyPoolNormal, rows)
	restarted.callback.Store(h.callback.Load())
	for _, row := range rows {
		restarted.observe(database.ProxyPoolNormal, row.URL)
	}
	require.EqualValues(t, 5000, calls.Load(), "all completed outcomes survive restart without retests")
}

func TestProxyProbeFirstUsePoolsAndConclusiveFailure(t *testing.T) {
	s, a := agentStoreFixture(t, 10)
	enableSIWCChildPools(t, s.db, database.ProxyPoolNormal, database.ProxyPoolLocal)
	for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
		for i := 0; i < 2; i++ {
			_, err := s.db.InsertProxy(t.Context(), fmt.Sprintf("http://%s-%d.test:80", pool, i), "exit", pool)
			require.NoError(t, err)
		}
	}
	require.NoError(t, s.db.SetLocalProxyPoolEnabled(t.Context(), true))
	require.NoError(t, s.ReloadProxyPool())
	require.NoError(t, s.SetProxyPoolEnabled(true))
	var probes []ProxyProbeTarget
	s.SetProxyProbeEnqueuer(func(target ProxyProbeTarget) bool { probes = append(probes, target); return true })
	ctx := WithSIWCRegistration(t.Context(), "agent-0")
	l, err := s.AcquireSIWCAgent(ctx, a, "owner", "sticky", "", "model")
	require.NoError(t, err)
	routes := s.ResolveSIWCAgentProxyRoutes(WithSIWCAgentLease(ctx, l), a, "")
	routes.ModelUsesNormal = true
	c := WithSIWCAgentProxyRoutes(ctx, routes)
	s.ObserveSIWCProxyUse(c)
	s.ObserveSIWCProxyUse(c)
	require.Len(t, probes, 1)
	require.Equal(t, database.ProxyPoolNormal, probes[0].Pool)
	first := l.proxyID
	l.Close()
	_, err = routes.ModelURL()
	require.NoError(t, err)
	l2, err := s.AcquireSIWCAgent(ctx, a, "owner", "sticky", "", "model")
	require.NoError(t, err)
	require.Equal(t, first, l2.proxyID, "ordinary use keeps the session's exit")
	l2.Close()
	routes.ModelUsesNormal = false
	c = WithSIWCAgentProxyRoutes(ctx, routes)
	s.ObserveSIWCProxyUse(c)
	require.Len(t, probes, 2)
	require.Equal(t, database.ProxyPoolLocal, probes[1].Pool)
	// Explicit failed test results still exclude the node and allow another
	// assigned exit. Removing model-connect cooldown must not bypass this state.
	n := s.proxyProbes.node(database.ProxyPoolNormal, routes.Normal.URL)
	s.ProxyProbeFinished(n.target, database.ProxyProbeResult{Conclusive: true, CheckedAt: time.Now().UnixMilli()}, nil)
	routes.ModelUsesNormal = true
	_, err = routes.ModelURL()
	require.Error(t, err)
	require.True(t, routes.Local.available(), "the other pool must remain independent")
	l3, err := s.AcquireSIWCAgent(ctx, a, "owner", "sticky", "", "model")
	require.NoError(t, err)
	require.NotEqual(t, first, l3.proxyID)
	l3.Close()
}

func TestProxyProbeStaleInventoryCannotReviveFailedNode(t *testing.T) {
	s := &Store{proxyProbes: &proxyProbeTracking{}}
	row := &database.ProxyRow{ID: 1, URL: "  http://old.test  ", PoolType: database.ProxyPoolNormal, Enabled: true, TestStatus: database.ProxyTestStatusUntested}
	s.proxyProbes.publish(database.ProxyPoolNormal, []*database.ProxyRow{row})
	n := s.proxyProbes.node(database.ProxyPoolNormal, "http://old.test")
	require.NotNil(t, n)
	s.ProxyProbeFinished(n.target, database.ProxyProbeResult{Conclusive: true, CheckedAt: 100}, nil)
	s.proxyProbes.publish(database.ProxyPoolNormal, []*database.ProxyRow{row})
	require.True(t, n.disabled.Load())
	row.ProbeCheckedAt = 101
	row.ProbeState = "success"
	row.TestStatus = database.ProxyTestStatusSuccess
	s.proxyProbes.publish(database.ProxyPoolNormal, []*database.ProxyRow{row})
	require.False(t, n.disabled.Load(), "a newer successful test can recover the proxy")
	s.ProxyProbeFinished(n.target, database.ProxyProbeResult{Conclusive: true, CheckedAt: 100}, nil)
	require.False(t, n.disabled.Load(), "a late callback cannot overwrite a newer published test")
}

func TestProxyProbeQueueBackoffAndReplacement(t *testing.T) {
	h := &proxyProbeTracking{}
	row := &database.ProxyRow{ID: 1, URL: "http://old.test", Enabled: true, TestStatus: database.ProxyTestStatusUntested}
	h.publish(database.ProxyPoolNormal, []*database.ProxyRow{row})
	var calls int
	h.callback.Store(&proxyProbeCallback{enqueue: func(ProxyProbeTarget) bool { calls++; return false }})
	for range 100 {
		h.observe(database.ProxyPoolNormal, row.URL)
	}
	require.Equal(t, 1, calls)
	row.URL = "http://new.test"
	h.publish(database.ProxyPoolNormal, []*database.ProxyRow{row})
	h.observe(database.ProxyPoolNormal, row.URL)
	require.Equal(t, 2, calls)
}

func BenchmarkProxyProbeAlreadyTested(b *testing.B) {
	h := &proxyProbeTracking{}
	rows := make([]*database.ProxyRow, 5000)
	for i := range rows {
		rows[i] = &database.ProxyRow{ID: int64(i + 1), URL: fmt.Sprintf("http://n-%d.test", i), Enabled: true, TestStatus: database.ProxyTestStatusSuccess, ProbeCheckedAt: 1, ProbeState: "success"}
	}
	h.publish(database.ProxyPoolNormal, rows)
	h.callback.Store(&proxyProbeCallback{enqueue: func(ProxyProbeTarget) bool { panic("unexpected re-probe") }})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h.observe(database.ProxyPoolNormal, rows[i%len(rows)].URL)
	}
}
