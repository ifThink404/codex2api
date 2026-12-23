package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

type selectionLatencyCache struct {
	cache.TokenCache
	reads atomic.Int64
	delay time.Duration
}

func (c *selectionLatencyCache) GetRuntime(ctx context.Context, ns, key string) (json.RawMessage, bool, error) {
	if ns == modelCooldownCacheNamespace {
		c.reads.Add(1)
		timer := time.NewTimer(c.delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-timer.C:
		}
	}
	return c.TokenCache.GetRuntime(ctx, ns, key)
}

func TestBalancedSelectionChecksOnlyCompetitiveCandidates(t *testing.T) {
	for _, mode := range []string{database.SessionBalanceDefault, database.SessionBalanceSession, database.SessionBalanceWindow} {
		t.Run(mode, func(t *testing.T) {
			backend := &selectionLatencyCache{TokenCache: cache.NewMemory(1), delay: 10 * time.Millisecond}
			t.Cleanup(func() { _ = backend.Close() })
			var accounts []*Account
			for i := range 20 {
				accounts = append(accounts, newFastSchedulerTestAccount(int64(i+1), HealthTierHealthy, 100, 10))
			}
			store := newSessionWindowBalanceStore(t, accounts...)
			t.Cleanup(store.Stop)
			store.tokenCache = backend
			store.SetSchedulerEngine("indexed")
			store.SetSessionBalanceMode(mode)
			started := time.Now()
			got, _ := store.NextForSessionWithFilter("new-session", 0, nil, store.WithModelCooldownFilter("gpt-6.1-sol", nil))
			require.NotNil(t, got)
			store.Release(got)
			t.Logf("mode=%s candidates=20 reads=%d elapsed=%s", mode, backend.reads.Load(), time.Since(started))
			require.EqualValues(t, 1, backend.reads.Load())
		})
	}
}

func TestBalancedSelectionFiltersInRankOrderAndHonorsRejections(t *testing.T) {
	for _, mode := range []string{database.SessionBalanceSession, database.SessionBalanceWindow} {
		t.Run(mode, func(t *testing.T) {
			scheduler := NewFastScheduler(10, "round_robin")
			a := newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 10)
			b := newFastSchedulerTestAccount(2, HealthTierHealthy, 100, 10)
			c := newFastSchedulerTestAccount(3, HealthTierHealthy, 100, 10)
			atomic.StoreInt64(&a.ActiveRequests, 3)
			atomic.StoreInt64(&b.ActiveRequests, 1)
			scheduler.Rebuild([]*Account{a, b, c})
			var checked []int64
			filter := func(account *Account) bool { checked = append(checked, account.ID()); return account.ID() != 3 }
			got := scheduler.acquireExcludingWithDispatch(0, nil, filter, DispatchPolicyStandard, nil, &freshSessionBalance{mode: mode})
			require.Same(t, b, got)
			scheduler.Release(got)
			require.Equal(t, []int64{3, 2}, checked, fmt.Sprint("uncompetitive candidates should not require remote checks: ", checked))
		})
	}
}

func TestRequestCooldownSelectionStopsOnCancellation(t *testing.T) {
	backend := &selectionLatencyCache{TokenCache: cache.NewMemory(1), delay: time.Second}
	t.Cleanup(func() { _ = backend.Close() })
	a := newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 10)
	b := newFastSchedulerTestAccount(2, HealthTierHealthy, 100, 10)
	store := newSessionWindowBalanceStore(t, a, b)
	t.Cleanup(store.Stop)
	store.tokenCache = backend
	store.SetSchedulerEngine("indexed")
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	started := time.Now()
	got, _ := store.NextForSessionWithFilter("canceling", 0, nil, store.WithModelCooldownFilterContext(ctx, "gpt-6.1-sol", nil))
	require.Nil(t, got)
	require.Less(t, time.Since(started), 250*time.Millisecond)
	require.EqualValues(t, 1, backend.reads.Load())
	require.Zero(t, a.GetActiveRequests())
	require.Zero(t, b.GetActiveRequests())
	require.False(t, a.IsModelRateLimited("gpt-6.1-sol"))
}

func TestSelectionWaitReleasesAccountAfterBudgetExpired(t *testing.T) {
	a := newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 10)
	store := newSessionWindowBalanceStore(t, a)
	t.Cleanup(store.Stop)
	store.SetSchedulerEngine("indexed")
	got, _ := store.WaitForSessionAvailableWithFilter(t.Context(), "expired", 10*time.Millisecond, 0, nil, func(*Account) bool { time.Sleep(40 * time.Millisecond); return true })
	require.Nil(t, got, "late synchronous results must not escape the wait budget")
	require.Zero(t, a.GetActiveRequests())
}
