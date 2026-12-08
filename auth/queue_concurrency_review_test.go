package auth

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCWarmupPersistenceDoesNotNotifyUnchangedCapacity(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint("storage_failure=", fail), func(t *testing.T) {
			warmupTestSettings(t)
			path := filepath.Join(t.TempDir(), "warmup.db")
			s, a := agentStoreFixtureAtPath(t, path, true, 8)
			if fail {
				db, err := sql.Open("sqlite", path)
				require.NoError(t, err)
				defer db.Close()
				_, err = db.ExecContext(t.Context(), `CREATE TRIGGER reject_warmup BEFORE UPDATE OF warmup_pending ON siwc_accounts BEGIN SELECT RAISE(ABORT, 'mock storage failure'); END`)
				require.NoError(t, err)
				defer db.ExecContext(t.Context(), "DROP TRIGGER reject_warmup")
			}
			p := a.siwcPool()
			var notifications atomic.Int64
			p.mu.Lock()
			p.warmupExpired = func() { notifications.Add(1) }
			wake := p.changed
			p.mu.Unlock()
			lease, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "shared-key", "first", "", "model")
			require.NoError(t, err)
			defer lease.Close()
			if fail {
				require.Eventually(t, func() bool {
					p.mu.Lock()
					defer p.mu.Unlock()
					return p.warmupRetryTimer != nil && p.warmupWriteHead == nil
				}, time.Second, time.Millisecond)
			} else {
				waitForWarmupPersistence(t, a)
			}
			require.Eventually(t, func() bool { p.mu.Lock(); defer p.mu.Unlock(); return !p.warmupNotifyRunning }, time.Second, time.Millisecond)
			t.Logf("unchanged warmup capacity: storage_failure=%t extra_scheduler_notifications=%d", fail, notifications.Load())
			require.Zero(t, notifications.Load(), "acknowledging or failing storage must not acquire the global scheduler/mutation locks again")
			select {
			case <-wake:
				t.Fatal("unchanged capacity must not wake every child-capacity waiter")
			default:
			}
		})
	}
}

func TestSIWCWarmupPersistedAckCannotSwallowExpiryWakeup(t *testing.T) {
	for _, changedDeadline := range []bool{false, true} {
		t.Run(fmt.Sprint("changed_deadline=", changedDeadline), func(t *testing.T) {
			p := newSIWCAgentPool()
			a := &siwcAgent{warmupUntil: time.UnixMilli(time.Now().Add(20 * time.Millisecond).UnixMilli())}
			var notifications atomic.Int64
			p.warmupExpired = func() { notifications.Add(1) }
			lease := &SIWCAgentLease{pool: p, agent: a, warmupExpired: p.warmupExpired}
			p.mu.Lock()
			lease.scheduleWarmupExpiryLocked(time.Until(a.warmupUntil))
			wake := p.changed
			state := a.warmupStateLocked()
			state.Revision++
			if changedDeadline {
				state.UntilMS -= 1000
			}
			// Expiry is due, but its callback cannot take the pool lock yet.
			// A storage acknowledgement races that callback under load.
			<-time.After(time.Until(a.warmupUntil) + 10*time.Millisecond)
			p.applyPersistedWarmupStateLocked(a, state)
			p.mu.Unlock()
			select {
			case <-wake:
			case <-time.After(time.Second):
				t.Fatal("storage acknowledgement swallowed the expiry capacity wakeup")
			}
			require.Eventually(t, func() bool { return notifications.Load() == 1 }, time.Second, time.Millisecond,
				"expiry must still restore the scheduler capacity exactly once")
		})
	}
}

func TestSIWCSlowWarmupStorageCanFillAndReleaseAllConcurrentSlots(t *testing.T) {
	warmupTestSettings(t)
	SetSIWCWarmupSettings(3, 10)
	const children, perChild = 9, 3
	workers := siwcAccountBudget(perChild)
	limits := make([]int, children)
	for i := range limits {
		limits[i] = 8
	}
	path := filepath.Join(t.TempDir(), "warmup.db")
	s, a := agentStoreFixtureAtPath(t, path, true, limits...)
	s.SetSchedulerEngine("indexed")
	tx := holdWarmupDatabaseWriter(t, path)
	defer tx.Rollback()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	ready := make(chan error, workers)
	var wg sync.WaitGroup
	started := time.Now()
	for i := range workers {
		wg.Go(func() {
			<-start
			selected := s.TakePreferredAccountWithDispatch(a.ID(), 0, nil, nil, DispatchPolicyStandard.WithModel("model"))
			if selected == nil {
				ready <- fmt.Errorf("outer reservation unavailable for worker %d", i)
				return
			}
			defer s.Release(selected)
			requestCtx := WithSIWCImmediateAdmission(WithSIWCRegistration(ctx, fmt.Sprintf("agent-%d", i/perChild)))
			lease, err := s.AcquireSIWCAgent(requestCtx, selected, "same-newapi-key", fmt.Sprintf("session-%d", i), "", "model")
			ready <- err
			if err != nil {
				return
			}
			defer lease.Close()
			select {
			case <-release:
				lease.Completed("same-newapi-key", "")
			case <-ctx.Done():
			}
		})
	}
	close(start)
	for range workers {
		select {
		case err := <-ready:
			require.NoError(t, err)
		case <-time.After(time.Second):
			t.Fatal("slow persistence prevented filling available concurrency")
		}
	}
	fillTime := time.Since(started)
	rows, waiting := a.SIWCAgentSnapshots()
	total := 0
	for _, row := range rows {
		require.Equal(t, perChild, row.Inflight)
		total += row.Inflight
	}
	require.Equal(t, workers, total)
	require.Zero(t, waiting)
	require.EqualValues(t, workers, a.GetActiveRequests())
	require.EqualValues(t, workers, accountOccupiedRequests(a))
	require.Nil(t, s.TakePreferredAccountWithDispatch(a.ID(), 0, nil, nil, DispatchPolicyStandard.WithModel("model")), "full capacity must still be enforced")
	unblock()
	wg.Wait()
	rows, _ = a.SIWCAgentSnapshots()
	for _, row := range rows {
		require.Zero(t, row.Inflight)
	}
	require.Zero(t, a.GetActiveRequests())
	require.Zero(t, accountOccupiedRequests(a))
	require.NoError(t, tx.Rollback())
	waitForWarmupPersistence(t, a)
	t.Logf("same NewAPI key: children=%d warmup_limit=%d peak_concurrency=%d fill=%s active_after=0 occupied_after=0", children, perChild, total, fillTime.Round(time.Millisecond))
}

func TestConcurrentBalancedSelectionFillsCapacityWhileFiltersWait(t *testing.T) {
	const accountsN, workers = 64, 128
	backend := &selectionLatencyCache{TokenCache: cache.NewMemory(1), delay: 2 * time.Millisecond}
	t.Cleanup(func() { backend.Close() })
	accounts := make([]*Account, accountsN)
	for i := range accounts {
		accounts[i] = newFastSchedulerTestAccount(int64(i+1), HealthTierHealthy, 100, 8)
	}
	s := newSessionWindowBalanceStore(t, accounts...)
	t.Cleanup(s.Stop)
	s.tokenCache = backend
	s.SetSchedulerEngine("indexed")
	s.SetSessionBalanceMode(database.SessionBalanceSession)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	ready := make(chan *Account, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			<-start
			picked, _ := s.NextForSessionWithFilter(fmt.Sprintf("concurrent-session-%d", i), 0, nil, s.WithModelCooldownFilterContext(ctx, "model", nil))
			ready <- picked
			if picked == nil {
				return
			}
			defer s.Release(picked)
			select {
			case <-release:
			case <-ctx.Done():
			}
		})
	}
	started := time.Now()
	close(start)
	for range workers {
		select {
		case picked := <-ready:
			require.NotNil(t, picked)
		case <-ctx.Done():
			t.Fatal("balanced selection failed to make progress")
		}
	}
	elapsed := time.Since(started)
	var active int64
	for _, a := range accounts {
		active += a.GetActiveRequests()
		require.LessOrEqual(t, accountOccupiedRequests(a), int64(8))
	}
	require.EqualValues(t, workers, active)
	unblock()
	wg.Wait()
	for _, a := range accounts {
		require.Zero(t, a.GetActiveRequests())
		require.Zero(t, accountOccupiedRequests(a))
	}
	t.Logf("indexed/session balance: workers=%d accounts=%d peak_concurrency=%d filter_reads=%d elapsed=%s all_slots_released=true", workers, accountsN, active, backend.reads.Load(), elapsed.Round(time.Millisecond))
}
