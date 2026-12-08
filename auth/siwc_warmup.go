package auth

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
)

// One atomic read publishes the settings pair consistently, without a database
// lookup. Zero initializes to the migration defaults, including in tests.
var siwcWarmupConfig atomic.Uint64

func SetSIWCWarmupSettings(concurrency, minutes int) {
	siwcWarmupConfig.Store(uint64(database.NormalizeSIWCWarmupMinutes(minutes))<<32 | uint64(database.NormalizeSIWCWarmupConcurrency(concurrency)))
}

func siwcWarmupSettings() (int, time.Duration) {
	v := siwcWarmupConfig.Load()
	return database.NormalizeSIWCWarmupConcurrency(int(v & 0xffffffff)), time.Duration(database.NormalizeSIWCWarmupMinutes(int(v>>32))) * time.Minute
}

func (a *siwcAgent) warming(now time.Time) bool {
	return a.warmupPending || now.Before(a.warmupUntil)
}

// The executor calls this only for an eligible, transient 403. Recovery requires
// this child's recent success rate, including this failure, to be below 75%.
// This is a child capacity cap, not a health tier or an authorization bypass. Existing streams
// drain normally; the next admission starts the recovery window after cooldown.
func (l *SIWCAgentLease) WarmupAfterForbidden() {
	if l == nil || l.pool == nil || !l.warmupFailure.CompareAndSwap(false, true) {
		return
	}
	l.pool.mu.Lock()
	requests, successes := l.agent.recentOutcomesLocked(time.Now())
	// Failure observation normally precedes Release, which records the outcome.
	// Include this 403 once, without counting other still-running calls as failures.
	if !l.released {
		requests++
	}
	if requests == 0 || int64(successes)*4 >= int64(requests)*3 || l.agent.warmupPending {
		l.pool.mu.Unlock()
		return
	}
	state := l.agent.warmupStateLocked()
	state.Pending, state.UntilMS = true, 0
	l.pool.applyWarmupStateLocked(l.agent, state)
	l.pool.queueWarmupStateLocked(l.agent)
	l.pool.signalLocked()
	l.pool.mu.Unlock()
	if l.onChange != nil {
		l.onChange()
	}
}

func (a *siwcAgent) stopWarmupTimerLocked() {
	a.warmupGeneration++
	if a.warmupTimer != nil {
		a.warmupTimer.Stop()
		a.warmupTimer = nil
	}
}

// At most one timer per warming child, never per request. The generation check
// prevents an old recovery timer from lifting a newly rearmed restriction.
func (l *SIWCAgentLease) startWarmupLocked(now time.Time) {
	a := l.agent
	if !a.warmupPending {
		return
	}
	_, duration := siwcWarmupSettings()
	state := a.warmupStateLocked()
	state.Pending, state.UntilMS = false, now.Add(duration).UnixMilli()
	if state.FirstUsedAtMS == 0 {
		state.FirstUsedAtMS = now.UnixMilli()
	}
	// Apply the same cap/deadline immediately. Existing leases drain normally;
	// new requests use ordinary capacity/spillover, never a storage wait gate.
	l.pool.applyWarmupStateLocked(a, state)
	l.pool.queueWarmupStateLocked(a)
}

// The local generation orders transitions and the persisted revision fences
// reloads/other workers. A stale write must not restore an older warmup window.
func (p *siwcAgentPool) queueWarmupStateLocked(a *siwcAgent) {
	if p.warmupDB == nil {
		return
	}
	a.warmupDirty = true
	if p.warmupStopped || a.warmupWrites > 0 {
		return
	}
	db, accountID := p.warmupDB, p.warmupAccountID
	a.warmupWrites++
	p.enqueueWarmupWriteLocked(context.Background(), "agent_state", func(ctx context.Context) (writeErr error) {
		defer func() {
			p.mu.Lock()
			a.warmupWrites--
			if a.warmupDirty && a.warmupWrites == 0 && !p.warmupStopped {
				if writeErr != nil {
					p.scheduleWarmupRetryLocked()
				} else {
					p.queueWarmupStateLocked(a)
				}
			}
			p.mu.Unlock()
		}()
		p.mu.Lock()
		current := false
		for _, child := range p.agents {
			if child == a {
				current = !p.warmupStopped
				break
			}
		}
		if !current {
			a.warmupDirty = false
		}
		// Coalesce transitions which occurred while this task was queued.
		state, generation := a.warmupStateLocked(), a.warmupGeneration
		// A queued parent reset owns the intervening transition. Let that
		// atomic write finish before saving the child's latest state; otherwise
		// this older task could partially persist a manual reset that then fails.
		parentResetQueued := a.warmupWrites > 1
		p.mu.Unlock()
		if !current || parentResetQueued {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		saved, updated, err := db.SaveSIWCAgentWarmupIfUnchanged(ctx, accountID, a.id, state)
		if err == nil && !updated {
			saved, err = db.GetSIWCAgentWarmup(ctx, accountID, a.id)
		}
		if err != nil {
			return fmt.Errorf("persist account warmup: %w", err)
		}
		p.mu.Lock()
		if a.warmupGeneration == generation && !p.warmupStopped {
			p.applyPersistedWarmupStateLocked(a, saved)
			a.warmupDirty = false
		} else if saved.Revision > a.warmupRevision {
			// A later queued transition keeps its local state but must compare
			// against the revision committed by this earlier write.
			a.warmupRevision = saved.Revision
		}
		p.mu.Unlock()
		return nil
	})
}

func (l *SIWCAgentLease) scheduleWarmupExpiryLocked(duration time.Duration) {
	a := l.agent
	a.stopWarmupTimerLocked()
	generation := a.warmupGeneration
	a.warmupTimer = time.AfterFunc(duration, func() {
		l.pool.mu.Lock()
		if a.warmupGeneration != generation {
			l.pool.mu.Unlock()
			return
		}
		a.warmupTimer = nil
		l.pool.signalLocked()
		l.pool.mu.Unlock()
		if l.warmupExpired != nil {
			l.warmupExpired()
		}
	})
}

// Admin settings changes are infrequent. Rebuild the account capacity index and
// wake blocked admissions; the concurrency cap itself is already hot-applied.
func (s *Store) RefreshSIWCWarmupSettings() {
	if s == nil {
		return
	}
	for _, a := range s.accountSnapshotAccounts() {
		if p := a.siwcPool(); p != nil {
			p.mu.Lock()
			p.signalLocked()
			p.mu.Unlock()
			s.siwcAgentChanged(a)
		}
	}
}

// Serialize the delayed index update with removals so it cannot reinsert an
// account that an administrator deleted while the recovery timer was running.
func (s *Store) siwcWarmupExpired(a *Account) {
	s.accountMutationMu.Lock()
	defer s.accountMutationMu.Unlock()
	select {
	case <-s.stopCh:
		return
	default:
	}
	if s.FindByID(a.DBID) == a {
		s.siwcAgentChanged(a)
	}
}

func (a *Account) stopSIWCWarmupTimers() {
	if p := a.siwcPool(); p != nil {
		p.mu.Lock()
		p.warmupStopped = true
		if p.warmupRetryTimer != nil {
			p.warmupRetryTimer.Stop()
			p.warmupRetryTimer = nil
		}
		for write := p.warmupWriteHead; write != nil; write = write.next {
			write.cancel()
		}
		removed := make([]string, 0, len(p.agents))
		for _, child := range p.agents {
			child.stopWarmupTimerLocked()
			removed = append(removed, child.id)
		}
		p.mu.Unlock()
		for _, id := range removed {
			notifySIWCAgentTransportCleanup(id)
		}
	}
}

func (s *Store) stopSIWCWarmupTimers() {
	accounts := s.accountSnapshotAccounts()
	// Graceful shutdown gives already admitted state one shared flush budget.
	// Never spend this budget per account, or make model requests wait for it.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, a := range accounts {
		if ctx.Err() != nil {
			break
		}
		if p := a.siwcPool(); p != nil {
			for ctx.Err() == nil {
				p.mu.Lock()
				for _, child := range p.agents {
					if child.warmupDirty && child.warmupWrites == 0 {
						p.queueWarmupStateLocked(child)
					}
				}
				tail := p.warmupWriteTail
				p.mu.Unlock()
				if tail == nil || tail.wait(ctx) != nil {
					break
				}
			}
		}
	}
	for _, a := range accounts {
		a.stopSIWCWarmupTimers()
	}
}

// Caller holds Account.mu; follow the account -> pool lock order used by the
// scheduler. Account-wide quota recovery caps each child independently. No
// timer runs while paused; each child's first admission starts its own window.
func (a *Account) armSIWCRecoveryWarmupLocked() {
	p := a.siwcAgents
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.armWarmupLocked(context.Background(), false)
}

func (a *siwcAgent) warmupStateLocked() database.SIWCAgentWarmupState {
	state := database.SIWCAgentWarmupState{FirstUsedAtMS: a.firstUsedAtMS, Pending: a.warmupPending, Revision: a.warmupRevision}
	if !a.warmupUntil.IsZero() {
		state.UntilMS = a.warmupUntil.UnixMilli()
	}
	return state
}

func (p *siwcAgentPool) applyWarmupStateLocked(a *siwcAgent, state database.SIWCAgentWarmupState) {
	a.stopWarmupTimerLocked()
	a.firstUsedAtMS, a.warmupRevision = state.FirstUsedAtMS, state.Revision
	a.warmupPending, a.warmupUntil = state.Pending, time.Time{}
	if state.UntilMS > 0 {
		a.warmupUntil = time.UnixMilli(state.UntilMS)
	}
	if !p.warmupStopped && !a.warmupPending && time.Until(a.warmupUntil) > 0 {
		l := &SIWCAgentLease{pool: p, agent: a, warmupExpired: p.warmupExpired}
		l.scheduleWarmupExpiryLocked(time.Until(a.warmupUntil))
	}
}

// Ordinary acknowledgements only advance storage metadata: request admission
// already published the runtime capacity. Notify the scheduler only if a newer
// stored lifecycle or a rollback changes whether this child is capped.
func (p *siwcAgentPool) applyPersistedWarmupStateLocked(a *siwcAgent, state database.SIWCAgentWarmupState) {
	current := a.warmupStateLocked()
	if current.Pending == state.Pending && current.UntilMS == state.UntilMS {
		// Keep the existing expiry callback, including one already waiting for
		// this lock. An acknowledgement must not cancel its capacity wakeup.
		a.firstUsedAtMS, a.warmupRevision = state.FirstUsedAtMS, state.Revision
		return
	}
	now := time.Now()
	wasWarming := a.warming(now)
	expiryPending := a.warmupTimer != nil && !wasWarming
	p.applyWarmupStateLocked(a, state)
	if wasWarming != a.warming(now) || expiryPending {
		p.signalLocked()
		p.notifyWarmupChangedLocked()
	}
}

// Caller holds Account.mu or owns an unpublished account. No hot-path I/O;
// persistence is used only when a new/rearmed warmup starts or is reset.
func (s *Store) configureSIWCWarmup(a *Account) {
	p := a.siwcAgents
	p.mu.Lock()
	p.warmupDB, p.warmupAccountID = s.db, a.DBID
	p.warmupExpired = func() { s.siwcWarmupExpired(a) }
	p.mu.Unlock()
}

func (p *siwcAgentPool) armWarmupLocked(ctx context.Context, rollback bool) *siwcWarmupWrite {
	if !rollback {
		pending := true
		for _, a := range p.agents {
			pending = pending && a.warmupPending
		}
		if pending {
			return nil
		}
	}
	type transition struct {
		agent      *siwcAgent
		before     database.SIWCAgentWarmupState
		dirty      bool
		generation uint64
	}
	changes := make([]transition, 0, len(p.agents))
	for _, a := range p.agents {
		state := a.warmupStateLocked()
		before, dirty := state, a.warmupDirty
		state.Pending, state.UntilMS = true, 0
		p.applyWarmupStateLocked(a, state)
		a.warmupDirty = p.warmupDB != nil
		changes = append(changes, transition{a, before, dirty, a.warmupGeneration})
	}
	p.signalLocked()
	if p.warmupDB == nil {
		return nil
	}
	db, accountID := p.warmupDB, p.warmupAccountID
	for _, change := range changes {
		change.agent.warmupWrites++
	}
	return p.enqueueWarmupWriteLocked(ctx, "reset", func(ctx context.Context) error {
		var saved map[string]database.SIWCAgentWarmupState
		err := ctx.Err()
		if err == nil {
			saved, err = db.ArmSIWCAccountWarmup(ctx, accountID)
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, change := range changes {
			a := change.agent
			a.warmupWrites--
			state, found := saved[a.id]
			if a.warmupGeneration == change.generation && !p.warmupStopped {
				if err == nil && found {
					p.applyPersistedWarmupStateLocked(a, state)
					a.warmupDirty = false
				} else if err != nil && rollback {
					p.applyPersistedWarmupStateLocked(a, change.before)
					a.warmupDirty = change.dirty
				}
			} else if found && state.Revision > a.warmupRevision {
				a.warmupRevision = state.Revision
			}
			if a.warmupDirty && a.warmupWrites == 0 && !p.warmupStopped {
				if err != nil {
					p.scheduleWarmupRetryLocked()
				} else {
					p.queueWarmupStateLocked(a)
				}
			}
		}
		return err
	})
}

// Manual status reset always re-arms SIWC, including otherwise healthy parents.
// Errors are returned so admin callers cannot claim a durable reset succeeded.
func (s *Store) ResetSIWCWarmup(ctx context.Context, a *Account) error {
	a.mu.Lock()
	p := a.siwcAgents
	if p == nil {
		a.mu.Unlock()
		return nil
	}
	p.mu.Lock()
	write := p.armWarmupLocked(ctx, true)
	p.mu.Unlock()
	a.recomputeSchedulerLocked(atomic.LoadInt64(&s.maxConcurrency))
	a.mu.Unlock()
	err := write.wait(ctx)
	s.siwcAgentChanged(a)
	return err
}
