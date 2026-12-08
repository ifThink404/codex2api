package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestProxyProbeJobsSharedLimitDedupAndPersistedNoRetest(t *testing.T) {
	db := newAdminProxyTestDB(t)
	var active, peak, calls atomic.Int32
	release := make(chan struct{})
	h := &Handler{db: db, proxyProbe: func(ctx context.Context, _, _ string) proxyProbeResult {
		n := active.Add(1)
		defer active.Add(-1)
		calls.Add(1)
		for prev := peak.Load(); n > prev && !peak.CompareAndSwap(prev, n); prev = peak.Load() {
		}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return proxyProbeResult{Error: "lookup service unavailable"}
	}}
	q := h.proxyTestJobs()
	require.Equal(t, 10, q.concurrency())
	var jobs []*proxyProbeJob
	var first auth.ProxyProbeTarget
	for i := 0; i < 40; i++ {
		u := fmt.Sprintf("http://job-%d.test:80", i)
		id, err := db.InsertProxy(t.Context(), u, "")
		require.NoError(t, err)
		target := auth.ProxyProbeTarget{ID: id, URL: u, Pool: database.ProxyPoolNormal}
		if i == 0 {
			first = target
		}
		job, err := q.enqueue(t.Context(), target, i == 0)
		require.NoError(t, err)
		jobs = append(jobs, job)
	}
	require.Eventually(t, func() bool { return active.Load() == 10 }, 3*time.Second, time.Millisecond)
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			target := first
			target.Force = true
			job, err := q.enqueue(t.Context(), target, false)
			require.NoError(t, err)
			require.Same(t, jobs[0], job)
		})
	}
	wg.Wait()
	q.setLimit(3)
	close(release)
	for _, job := range jobs {
		select {
		case <-job.done:
		case <-time.After(10 * time.Second):
			t.Fatal("probe queue did not drain")
		}
		require.NoError(t, job.err)
	}
	require.EqualValues(t, 10, peak.Load())
	require.EqualValues(t, 40, calls.Load())
	row, err := db.GetProxy(t.Context(), first.ID)
	require.NoError(t, err)
	require.Equal(t, "inconclusive", row.ProbeState)
	require.Positive(t, row.ProbeCheckedAt)
	// Recreating the scheduler simulates restart: DB records must prevent a probe.
	h2 := &Handler{db: db, proxyProbe: func(context.Context, string, string) proxyProbeResult {
		t.Error("tested node probed again")
		return proxyProbeResult{}
	}}
	result, err := h2.testProxyManaged(t.Context(), row, false)
	require.NoError(t, err)
	require.True(t, result.Skipped)
	// An explicit retest is still available, and can recover a previously failed node.
	h2.proxyProbe = func(context.Context, string, string) proxyProbeResult {
		return proxyProbeResult{Success: true, Conclusive: true, IP: "127.0.0.1"}
	}
	result, err = h2.testProxyManaged(t.Context(), row, true)
	require.NoError(t, err)
	require.True(t, result.Success)
}

func TestProxyProbeOnlyUntestedFiltersOnServer(t *testing.T) {
	db := newAdminProxyTestDB(t)
	var ids []int64
	for i := 0; i < 4; i++ {
		id, err := db.InsertProxy(t.Context(), fmt.Sprintf("http://filter-%d.test:80", i), "")
		require.NoError(t, err)
		ids = append(ids, id)
	}
	require.NoError(t, db.UpdateProxyTestResult(t.Context(), ids[1], "http://filter-1.test:80", database.ProxyTestStatusSuccess, "1.2.3.4", "", 1))
	stamp, ok, err := db.ClaimProxyProbe(t.Context(), ids[2], "http://filter-2.test:80", false)
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, db.CompleteProxyProbe(t.Context(), ids[2], "http://filter-2.test:80", stamp, proxyProbeResult{Error: "unknown"}))
	enabled := false
	require.NoError(t, db.UpdateProxy(t.Context(), ids[3], nil, nil, &enabled))
	var calls atomic.Int32
	h := &Handler{db: db, proxyProbe: func(context.Context, string, string) proxyProbeResult {
		calls.Add(1)
		return proxyProbeResult{Success: true, Conclusive: true}
	}, reloadProxyPoolFn: func() error { return nil }}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/admin/proxies/test-all", strings.NewReader(fmt.Sprintf(`{"ids":[%d,%d,%d,%d],"only_untested":true}`, ids[0], ids[1], ids[2], ids[3])))
	h.TestAllProxies(c)
	require.Equal(t, 200, rec.Code)
	require.EqualValues(t, 1, calls.Load())
	require.Contains(t, rec.Body.String(), `"skipped":true`)
}

func TestProxyProbeSettingsAPIValidation(t *testing.T) {
	db := newAdminProxyTestDB(t)
	h := &Handler{db: db}
	for _, body := range []string{`{"concurrency":0}`, `{"concurrency":65}`, `{"concurrency":1.5}`, `{}`} {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		h.UpdateProxyTestSettings(c)
		require.Equal(t, 400, rec.Code)
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"concurrency":7}`))
	c.Request.Header.Set("Content-Type", "application/json")
	h.UpdateProxyTestSettings(c)
	require.Equal(t, 200, rec.Code)
	require.Equal(t, 7, h.proxyTestJobs().concurrency())
}

func TestProxyProbeQueueBoundAndManualPriority(t *testing.T) {
	db := newAdminProxyTestDB(t)
	release := make(chan struct{})
	started := make(chan string, proxyProbeQueueLimit+1)
	h := &Handler{db: db, proxyProbe: func(ctx context.Context, url, _ string) proxyProbeResult {
		started <- url
		if url == "http://first.test" {
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return proxyProbeResult{}
	}}
	q := h.proxyTestJobs()
	q.setLimit(1)
	_, err := q.enqueue(t.Context(), auth.ProxyProbeTarget{URL: "http://first.test"}, true)
	require.NoError(t, err)
	require.Equal(t, "http://first.test", <-started)
	jobs := make([]*proxyProbeJob, 0, proxyProbeQueueLimit)
	for i := 0; i < 5000; i++ {
		job, err := q.enqueue(t.Context(), auth.ProxyProbeTarget{URL: fmt.Sprintf("http://auto-%d.test", i)}, true)
		require.NoError(t, err)
		jobs = append(jobs, job)
	}
	manual, err := q.enqueue(t.Context(), auth.ProxyProbeTarget{URL: "http://manual.test"}, false)
	require.NoError(t, err)
	jobs = append(jobs, manual)
	for i := len(jobs) + 1; i < proxyProbeQueueLimit; i++ {
		job, err := q.enqueue(t.Context(), auth.ProxyProbeTarget{URL: fmt.Sprintf("http://extra-%d.test", i)}, true)
		require.NoError(t, err)
		jobs = append(jobs, job)
	}
	_, err = q.enqueue(t.Context(), auth.ProxyProbeTarget{URL: "http://overflow.test"}, true)
	require.Error(t, err)
	close(release)
	require.Equal(t, "http://manual.test", <-started, "manual testing must not wait behind thousands of automatic probes")
	for _, job := range jobs {
		select {
		case <-job.done:
			require.NoError(t, job.err)
		case <-time.After(5 * time.Second):
			t.Fatal("queue did not drain")
		}
	}
	q.mu.Lock()
	require.Zero(t, q.queue.Len())
	require.Empty(t, q.active)
	q.mu.Unlock()
}
