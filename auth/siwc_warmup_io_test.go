package auth

import (
	"context"
	"database/sql"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

type warmupAdmissionResult struct {
	lease *SIWCAgentLease
	err   error
}

func holdWarmupDatabaseWriter(t *testing.T, path string) *sql.Tx {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { tx.Rollback() })
	_, err = tx.ExecContext(t.Context(), "UPDATE siwc_accounts SET warmup_revision=warmup_revision")
	require.NoError(t, err)
	return tx
}

func waitForWarmupWrite(t *testing.T, p *siwcAgentPool) {
	t.Helper()
	require.Eventually(t, func() bool {
		if !p.mu.TryLock() {
			return false
		}
		defer p.mu.Unlock()
		return p.warmupWriteHead != nil
	}, time.Second, time.Millisecond)
}

func waitForWarmupPersistence(t *testing.T, a *Account) {
	t.Helper()
	p := a.siwcPool()
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, child := range p.agents {
			if child.warmupDirty || child.warmupWrites != 0 {
				return false
			}
		}
		return p.warmupWriteHead == nil
	}, 5*time.Second, 5*time.Millisecond)
}

func TestSIWCWarmupStorageDoesNotBlockReleaseOrOtherAccounts(t *testing.T) {
	for _, operation := range []string{"start", "manual_reset", "quota_pause"} {
		t.Run(operation, func(t *testing.T) {
			warmupTestSettings(t)
			path := filepath.Join(t.TempDir(), "warmup.db")
			s, a := agentStoreFixtureAtPath(t, path, false, 8, 8)
			s.SetSchedulerEngine("indexed")
			healthy, err := s.AcquireSIWCAgent(WithSIWCRegistration(t.Context(), "agent-1"), a, "owner", "healthy", "", "model")
			require.NoError(t, err)
			t.Cleanup(healthy.Close)
			if operation == "start" {
				_, err = s.db.SaveSIWCAgentWarmup(t.Context(), a.ID(), "agent-0", database.SIWCAgentWarmupState{Pending: true})
				require.NoError(t, err)
				require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
			}
			independent := newFastSchedulerTestAccount(a.ID()+1000, HealthTierHealthy, 100, 8)
			s.AddAccount(independent)
			scheduler := s.getFastScheduler()
			tx := holdWarmupDatabaseWriter(t, path)
			// Roll back before any fixture cleanup waits for the blocked worker.
			defer tx.Rollback()
			done := make(chan warmupAdmissionResult, 1)
			go func() {
				var r warmupAdmissionResult
				switch operation {
				case "start":
					ctx := WithSIWCImmediateAdmission(WithSIWCRegistration(t.Context(), "agent-0"))
					r.lease, r.err = s.AcquireSIWCAgent(ctx, a, "owner", "starting", "", "model")
				case "manual_reset":
					r.err = s.ResetSIWCWarmup(t.Context(), a)
				case "quota_pause":
					s.MarkSIWCUsageLimited(a, time.Now().Add(time.Hour))
				}
				done <- r
			}()
			waitForWarmupWrite(t, a.siwcPool())
			released := make(chan struct{})
			go func() { healthy.Close(); close(released) }()
			selection := make(chan struct{})
			go func() {
				// Reading the warming parent must not pin the global scheduler.
				picked := scheduler.AcquireExcludingWithFilter(0, map[int64]bool{independent.ID(): true}, nil)
				if picked != nil {
					s.Release(picked)
				}
				close(selection)
			}()
			other := make(chan *Account, 1)
			go func() { other <- scheduler.AcquireExcludingWithFilter(0, map[int64]bool{a.ID(): true}, nil) }()
			for _, event := range []<-chan struct{}{released, selection} {
				select {
				case <-event:
				case <-time.After(250 * time.Millisecond):
					t.Fatal("warmup storage held a runtime lock")
				}
			}
			select {
			case picked := <-other:
				require.Same(t, independent, picked)
				s.Release(picked)
			case <-time.After(250 * time.Millisecond):
				t.Fatal("warmup storage blocked an unrelated account")
			}
			if operation == "start" {
				select {
				case result := <-done:
					require.NoError(t, result.err)
					require.NotNil(t, result.lease)
					result.lease.Completed("owner", "")
					result.lease.Close()
				case <-time.After(250 * time.Millisecond):
					t.Fatal("first admission waited for storage")
				}
			}
			require.NoError(t, tx.Rollback())
			if operation != "start" {
				select {
				case result := <-done:
					require.NoError(t, result.err)
				case <-time.After(3 * time.Second):
					t.Fatal("warmup operation did not complete")
				}
			}
			waitForWarmupPersistence(t, a)
		})
	}
}

func TestSIWCWarmupSlowPersistenceAllowsAdmissionAndCancellation(t *testing.T) {
	warmupTestSettings(t)
	path := filepath.Join(t.TempDir(), "warmup.db")
	s, a := agentStoreFixtureAtPath(t, path, true, 8)
	tx := holdWarmupDatabaseWriter(t, path)
	defer tx.Rollback()
	ctx, cancel := context.WithCancel(WithSIWCImmediateAdmission(t.Context()))
	defer cancel()
	first, err := s.AcquireSIWCAgent(ctx, a, "owner", "first", "", "model")
	require.NoError(t, err)
	t.Cleanup(first.Close)
	p := a.siwcPool()
	waitForWarmupWrite(t, p)
	second, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "second", "", "model")
	require.NoError(t, err)
	t.Cleanup(second.Close)
	cancel()
	require.Eventually(t, func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.total == 1 }, 250*time.Millisecond, time.Millisecond)
	second.Completed("owner", "")
	second.Close()
	require.NoError(t, tx.Rollback())
	waitForWarmupPersistence(t, a)
	saved, err := s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	require.EqualValues(t, 2, saved[0].Warmup.Revision, "first admissions share one asynchronous state write")
}

func TestSIWCWarmupResetOrdersAfterAnInFlightStart(t *testing.T) {
	warmupTestSettings(t)
	path := filepath.Join(t.TempDir(), "warmup.db")
	s, a := agentStoreFixtureAtPath(t, path, true, 8)
	tx := holdWarmupDatabaseWriter(t, path)
	defer tx.Rollback()
	lease, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "first", "", "model")
	require.NoError(t, err)
	t.Cleanup(lease.Close)
	p := a.siwcPool()
	waitForWarmupWrite(t, p)
	// A queued child write may be coalesced if a reset arrives before the
	// worker has picked it up. Wait for the transaction to be blocked by our
	// separate SQLite writer so this test exercises an actual in-flight start.
	require.Eventually(t, func() bool { return s.db.Stats().InUse > 0 }, time.Second, time.Millisecond)
	reset := make(chan error, 1)
	go func() { reset <- s.ResetSIWCWarmup(t.Context(), a) }()
	require.Eventually(t, func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.warmupWriteHead != p.warmupWriteTail }, time.Second, time.Millisecond)
	lease.Completed("owner", "")
	lease.Close()
	require.NoError(t, tx.Rollback())
	require.NoError(t, <-reset)
	waitForWarmupPersistence(t, a)
	saved, err := s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	rows, _ := a.SIWCAgentSnapshots()
	require.True(t, saved[0].Warmup.Pending)
	require.True(t, rows[0].WarmupPending)
	require.True(t, rows[0].WarmupUntil.IsZero())
	require.Equal(t, 1, rows[0].Successes5m, "live requests finish after reset")
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	rows, _ = a.SIWCAgentSnapshots()
	require.True(t, rows[0].WarmupPending)
}

func TestSIWCWarmupFailedManualResetRestoresLocalState(t *testing.T) {
	warmupTestSettings(t)
	path := filepath.Join(t.TempDir(), "warmup.db")
	s, a := agentStoreFixtureAtPath(t, path, false, 8)
	before, err := s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	_, err = db.ExecContext(t.Context(), `CREATE TRIGGER reject_warmup BEFORE UPDATE OF warmup_pending ON siwc_accounts BEGIN SELECT RAISE(ABORT, 'warmup write failed'); END`)
	require.NoError(t, err)
	require.ErrorContains(t, s.ResetSIWCWarmup(t.Context(), a), "warmup write failed")
	rows, _ := a.SIWCAgentSnapshots()
	require.False(t, rows[0].Warmup)
	require.Equal(t, 8, rows[0].Limit)
	after, err := s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	require.Equal(t, before[0].Warmup, after[0].Warmup)
}

func TestSIWCWarmupQueuedStartRespectsNewerPersistedLifecycle(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixtureWithFirstUse(t, true, 8)
	p := a.siwcPool()
	var notifications atomic.Int64
	entered, release := make(chan struct{}), make(chan struct{})
	p.mu.Lock()
	gate := p.enqueueWarmupWriteLocked(t.Context(), "test_gate", func(ctx context.Context) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	p.mu.Unlock()
	defer close(release)
	<-entered
	lease, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "first", "", "model")
	require.NoError(t, err)
	defer lease.Close()
	require.Equal(t, 3, lease.Limit, "local warmup applies without waiting for storage")
	saved, err := s.db.SaveSIWCAgentWarmup(t.Context(), a.ID(), "agent-0", database.SIWCAgentWarmupState{FirstUsedAtMS: time.Now().Add(-time.Hour).UnixMilli(), UntilMS: time.Now().Add(-time.Minute).UnixMilli()})
	require.NoError(t, err)
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	rows, _ := a.SIWCAgentSnapshots()
	require.True(t, rows[0].Warmup, "reload preserves dirty state until version reconciliation")
	// Reload reinstalls the store's callback; instrument that current callback.
	p.mu.Lock()
	originalNotify := p.warmupExpired
	p.warmupExpired = func() { originalNotify(); notifications.Add(1) }
	wake := p.changed
	p.mu.Unlock()
	gate.cancel()
	waitForWarmupPersistence(t, a)
	after, err := s.db.GetSIWCAgentWarmup(t.Context(), a.ID(), "agent-0")
	require.NoError(t, err)
	require.Equal(t, saved, after)
	rows, _ = a.SIWCAgentSnapshots()
	require.Equal(t, 8, rows[0].Limit)
	require.Equal(t, 1, rows[0].Inflight, "reconciliation must not terminate the live lease")
	select {
	case <-wake:
	default:
		t.Fatal("lifting the cap must wake child-capacity waiters")
	}
	require.Eventually(t, func() bool { return notifications.Load() == 1 }, time.Second, time.Millisecond,
		"a persisted transition lifting the cap still needs exactly one scheduler update")
}

func TestSIWCWarmupSlowPersistenceNeverBecomesAdmissionTimeout(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixtureWithFirstUse(t, true, 8)
	p := a.siwcPool()
	entered, release := make(chan struct{}), make(chan struct{})
	p.mu.Lock()
	gate := p.enqueueWarmupWriteLocked(t.Context(), "test_slow_driver", func(context.Context) error { close(entered); <-release; return nil })
	p.mu.Unlock()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	<-entered
	started := time.Now()
	lease, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "first", "", "model")
	require.NoError(t, err)
	require.Less(t, time.Since(started), 250*time.Millisecond)
	lease.Completed("owner", "")
	lease.Close()
	// The previous patch returned an admission error after this much storage queueing.
	<-time.After(2100 * time.Millisecond)
	lease, err = s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "next", "", "model")
	require.NoError(t, err)
	lease.Completed("owner", "")
	lease.Close()
	rows, _ := a.SIWCAgentSnapshots()
	require.Equal(t, 2, rows[0].Successes5m)
	close(release)
	<-gate.done
	waitForWarmupPersistence(t, a)
	saved, err := s.db.GetSIWCAgentWarmup(t.Context(), a.ID(), "agent-0")
	require.NoError(t, err)
	require.False(t, saved.Pending)
	require.EqualValues(t, 2, saved.Revision)
}

func TestSIWCWarmupPersistenceFailureRetriesWithoutFailingRequests(t *testing.T) {
	warmupTestSettings(t)
	path := filepath.Join(t.TempDir(), "warmup.db")
	s, a := agentStoreFixtureAtPath(t, path, true, 8)
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	_, err = db.ExecContext(t.Context(), `CREATE TRIGGER reject_warmup BEFORE UPDATE OF warmup_pending ON siwc_accounts BEGIN SELECT RAISE(ABORT, 'mock warmup outage'); END`)
	require.NoError(t, err)
	lease, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "first", "", "model")
	require.NoError(t, err)
	lease.Completed("owner", "")
	lease.Close()
	p := a.siwcPool()
	require.Eventually(t, func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.warmupRetryTimer != nil }, time.Second, time.Millisecond)
	before, _ := a.SIWCAgentSnapshots()
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	lease, err = s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "second", "", "model")
	require.NoError(t, err)
	lease.Completed("owner", "")
	lease.Close()
	after, _ := a.SIWCAgentSnapshots()
	require.Equal(t, before[0].WarmupUntil, after[0].WarmupUntil, "reload and retry must not restart the window")
	require.Equal(t, 2, after[0].Successes5m)
	_, err = db.ExecContext(t.Context(), "DROP TRIGGER reject_warmup")
	require.NoError(t, err)
	waitForWarmupPersistence(t, a)
	saved, err := s.db.GetSIWCAgentWarmup(t.Context(), a.ID(), "agent-0")
	require.NoError(t, err)
	require.Equal(t, before[0].WarmupUntil.UnixMilli(), saved.UntilMS)
	require.False(t, saved.Pending)
}

func TestSIWCWarmupGracefulStopFlushesAdmittedState(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixtureWithFirstUse(t, true, 8)
	p := a.siwcPool()
	entered, release := make(chan struct{}), make(chan struct{})
	p.mu.Lock()
	p.enqueueWarmupWriteLocked(t.Context(), "test_gate", func(ctx context.Context) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	p.mu.Unlock()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	<-entered
	// Queue a reset first, then admit while its durable write is still pending.
	// Its completion must enqueue the newer started window for shutdown to flush.
	reset := make(chan error, 1)
	go func() { reset <- s.ResetSIWCWarmup(t.Context(), a) }()
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.warmupWriteTail.operation == "reset"
	}, time.Second, time.Millisecond)
	lease, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "first", "", "model")
	require.NoError(t, err)
	lease.Completed("owner", "")
	lease.Close()
	before, _ := a.SIWCAgentSnapshots()
	stopped := make(chan struct{})
	go func() { s.Stop(); close(stopped) }()
	<-s.stopCh
	close(release)
	require.NoError(t, <-reset)
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not complete")
	}
	saved, err := s.db.GetSIWCAgentWarmup(t.Context(), a.ID(), "agent-0")
	require.NoError(t, err)
	require.False(t, saved.Pending)
	require.Equal(t, before[0].WarmupUntil.UnixMilli(), saved.UntilMS)
	restarted := NewStore(s.db, nil, &database.SystemSettings{MaxConcurrency: 8})
	t.Cleanup(restarted.Stop)
	require.NoError(t, restarted.LoadAccountByID(t.Context(), a.ID()))
	rows, _ := restarted.FindByID(a.ID()).SIWCAgentSnapshots()
	require.Equal(t, before[0].WarmupUntil, rows[0].WarmupUntil)
}

func TestSIWCWarmupQueuedAgentWriteCannotPartiallyPersistFailedParentReset(t *testing.T) {
	warmupTestSettings(t)
	path := filepath.Join(t.TempDir(), "warmup.db")
	s, a := agentStoreFixtureAtPath(t, path, true, 8)
	p := a.siwcPool()
	entered, release := make(chan struct{}), make(chan struct{})
	p.mu.Lock()
	p.enqueueWarmupWriteLocked(t.Context(), "test_gate", func(ctx context.Context) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	p.mu.Unlock()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	<-entered
	lease, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "first", "", "model")
	require.NoError(t, err)
	defer lease.Close()
	before, _ := a.SIWCAgentSnapshots()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	_, err = db.ExecContext(t.Context(), `CREATE TRIGGER reject_parent_reset BEFORE UPDATE OF warmup_pending ON siwc_accounts
		WHEN NEW.first_used_at_ms=OLD.first_used_at_ms AND NEW.warmup_pending=TRUE
		BEGIN SELECT RAISE(ABORT, 'mock parent reset failure'); END`)
	require.NoError(t, err)
	reset := make(chan error, 1)
	go func() { reset <- s.ResetSIWCWarmup(t.Context(), a) }()
	require.Eventually(t, func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.warmupWriteTail.operation == "reset" }, time.Second, time.Millisecond)
	close(release)
	require.ErrorContains(t, <-reset, "mock parent reset failure")
	waitForWarmupPersistence(t, a)
	saved, err := s.db.GetSIWCAgentWarmup(t.Context(), a.ID(), "agent-0")
	require.NoError(t, err)
	require.False(t, saved.Pending)
	require.Equal(t, before[0].WarmupUntil.UnixMilli(), saved.UntilMS)
	rows, _ := a.SIWCAgentSnapshots()
	require.Equal(t, 1, rows[0].Inflight)
}
