package auth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func proxyUsageFixture(count int) (*proxyUsageHealth, []*database.ProxyRow, chan func(context.Context)) {
	tasks := make(chan func(context.Context), 2)
	h := &proxyUsageHealth{start: func(task func(context.Context)) bool { tasks <- task; return true }}
	rows := make([]*database.ProxyRow, count)
	for i := range rows {
		rows[i] = &database.ProxyRow{ID: int64(i + 1), URL: fmt.Sprintf("http://proxy-%d.test:80", i), Enabled: true, TestStatus: database.ProxyTestStatusUntested}
	}
	h.publish(database.ProxyPoolNormal, rows)
	return h, rows, tasks
}

func TestProxyUsageHealthBatches5000AndDeduplicatesConcurrentSuccess(t *testing.T) {
	h, rows, tasks := proxyUsageFixture(5000)
	seen := make(map[int64]int)
	writes := 0
	h.write = func(_ context.Context, used []database.ProxyUsageSuccess) (map[int64]bool, error) {
		require.LessOrEqual(t, len(used), 128)
		writes++
		confirmed := make(map[int64]bool)
		for _, node := range used {
			seen[node.ID]++
			confirmed[node.ID] = true
		}
		return confirmed, nil
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for _, row := range rows {
				h.observe(database.ProxyPoolNormal, row.URL)
			}
		})
	}
	wg.Wait()
	h.publish(database.ProxyPoolNormal, rows) // A stale reload cannot duplicate queued work.
	require.Len(t, tasks, 1)
	(<-tasks)(t.Context())
	require.Equal(t, 40, writes)
	require.Len(t, seen, 5000)
	for _, n := range seen {
		require.Equal(t, 1, n)
	}
	h.publish(database.ProxyPoolNormal, rows)
	for _, row := range rows {
		h.observe(database.ProxyPoolNormal, row.URL)
	}
	require.Empty(t, tasks, "confirmed nodes do not schedule more writes")
}

func TestProxyUsageHealthBoundedQueueAndRetry(t *testing.T) {
	h, rows, tasks := proxyUsageFixture(proxyUsageQueueLimit + 1)
	h.write = func(_ context.Context, used []database.ProxyUsageSuccess) (map[int64]bool, error) {
		confirmed := make(map[int64]bool)
		for _, node := range used {
			confirmed[node.ID] = true
		}
		return confirmed, nil
	}
	for _, row := range rows {
		h.observe(database.ProxyPoolNormal, row.URL)
	}
	require.Len(t, h.pending, proxyUsageQueueLimit)
	last := (*h.normal.Load())[rows[len(rows)-1].URL]
	require.Zero(t, last.state.Load())
	require.Greater(t, last.retryAt.Load(), time.Now().UnixNano())
	(<-tasks)(t.Context())
	last.retryAt.Store(0)
	h.observe(database.ProxyPoolNormal, last.identity.URL)
	(<-tasks)(t.Context())
	require.EqualValues(t, proxyUsageConfirmed, last.state.Load())

	h, rows, tasks = proxyUsageFixture(1)
	h.write = func(context.Context, []database.ProxyUsageSuccess) (map[int64]bool, error) {
		return nil, errors.New("database unavailable")
	}
	h.observe(database.ProxyPoolNormal, rows[0].URL)
	(<-tasks)(t.Context())
	node := (*h.normal.Load())[rows[0].URL]
	h.observe(database.ProxyPoolNormal, rows[0].URL)
	require.Empty(t, tasks, "write failure must back off")
	require.Zero(t, node.state.Load())
	node.retryAt.Store(0)
	h.write = func(context.Context, []database.ProxyUsageSuccess) (map[int64]bool, error) {
		return map[int64]bool{1: true}, nil
	}
	h.observe(database.ProxyPoolNormal, rows[0].URL)
	(<-tasks)(t.Context())
	require.EqualValues(t, proxyUsageConfirmed, node.state.Load())
}

func TestProxyUsageHealthActualPoolDirectAndStaleResults(t *testing.T) {
	h, rows, tasks := proxyUsageFixture(1)
	local := *rows[0]
	local.ID = 2 // Same URL in two pools must not confirm the unused one.
	h.publish(database.ProxyPoolLocal, []*database.ProxyRow{&local})
	s := &Store{proxyUsageHealth: h}
	seen := make(map[int64]bool)
	h.write = func(_ context.Context, used []database.ProxyUsageSuccess) (map[int64]bool, error) {
		for _, node := range used {
			seen[node.ID] = true
		}
		return nil, nil // CAS lost to an explicit failure or edit.
	}
	routes := SIWCAgentProxyRoutes{Normal: LocalProxyRoute{URL: rows[0].URL, Usable: true}, Local: LocalProxyRoute{URL: local.URL, Usable: true}, ModelUsesNormal: true}
	s.RecordSIWCAgentProxySuccess(WithSIWCAgentProxyRoutes(t.Context(), routes))
	(<-tasks)(t.Context())
	require.Equal(t, map[int64]bool{1: true}, seen)
	s.RecordSIWCAgentProxySuccess(WithSIWCAgentProxyRoutes(t.Context(), routes))
	require.Empty(t, tasks, "CAS misses await a fresh inventory")
	h.publish(database.ProxyPoolNormal, rows)
	s.RecordSIWCAgentProxySuccess(WithSIWCAgentProxyRoutes(t.Context(), routes))
	(<-tasks)(t.Context())
	routes.ModelUsesNormal = false
	routes.Local.URL = "" // Disabled local pool routes directly, even with a proxy ID.
	routes.Local.ProxyID = local.ID
	s.RecordSIWCAgentProxySuccess(WithSIWCAgentProxyRoutes(t.Context(), routes))
	routes.Local.URL, routes.Local.Usable = local.URL, false
	s.RecordSIWCAgentProxySuccess(WithSIWCAgentProxyRoutes(t.Context(), routes))
	s.RecordSIWCAgentProxySuccess(t.Context())
	require.Empty(t, tasks)
	routes.Local.Usable = true
	s.RecordSIWCAgentProxySuccess(WithSIWCAgentProxyRoutes(t.Context(), routes))
	(<-tasks)(t.Context())
	require.Equal(t, map[int64]bool{1: true, 2: true}, seen)
}

func TestProxyUsageHealthShutdownAndRejectedWriter(t *testing.T) {
	for _, reject := range []bool{false, true} {
		t.Run(fmt.Sprint(reject), func(t *testing.T) {
			h, rows, tasks := proxyUsageFixture(1)
			h.write = func(context.Context, []database.ProxyUsageSuccess) (map[int64]bool, error) {
				t.Fatal("shutdown must not start SQL")
				return nil, nil
			}
			if reject {
				h.start = func(func(context.Context)) bool { return false }
			}
			h.observe(database.ProxyPoolNormal, rows[0].URL)
			if !reject {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				(<-tasks)(ctx)
			}
			require.Empty(t, h.pending)
			require.False(t, h.running)
			node := (*h.normal.Load())[rows[0].URL]
			require.Zero(t, node.state.Load())
			require.Positive(t, node.retryAt.Load())
		})
	}
}

func BenchmarkProxyUsageHealthConfirmed(b *testing.B) {
	h, rows, _ := proxyUsageFixture(5000)
	for _, node := range *h.normal.Load() {
		node.state.Store(proxyUsageConfirmed)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h.observe(database.ProxyPoolNormal, rows[i%len(rows)].URL)
	}
}
