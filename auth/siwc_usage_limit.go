package auth

import (
	"context"
	"errors"
	"log"
	"sync/atomic"
	"time"
)

// Unlike a local WHAM fence, this records an actual Subscription Sharing
// rejection. Credits, model overrides and native quota probes cannot bypass it.
const SIWCUsageLimitCooldownReason = "siwc_usage_limit"

var ErrSIWCUsageLimited = errors.New("SIWC subscription usage is paused")

func cooldownActive(reason string, until, now time.Time) bool {
	if IgnoreUnknownAccountCooldown(reason) {
		return false
	}
	return until.After(now) || (reason == SIWCUsageLimitCooldownReason && until.IsZero())
}

func (a *Account) cooldownActiveLocked(now time.Time) bool {
	return a.Status == StatusCooldown && cooldownActive(a.CooldownReason, a.CooldownUtil, now)
}

func (a *Account) siwcUsageLimitedLocked(now time.Time) bool {
	return a.CooldownReason == SIWCUsageLimitCooldownReason && a.cooldownActiveLocked(now)
}

func (a *Account) SIWCUsageLimited() bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.siwcUsageLimitedLocked(time.Now())
}

// A zero result means the reset is unknown, not that the quota has recovered.
// Never manufacture a weekly reset from the error code alone. Use the same
// observed Codex quota-window boundaries already shown on the account. When no
// exhausted window or explicit deadline identifies the limit, retry at the
// nearest observed reset even if the usage sample has not yet reached 100%.
func (a *Account) siwcUsageLimitUntilLocked(now, explicitReset time.Time) time.Time {
	var until, nearest time.Time
	unknown := false
	include := func(pct float64, valid bool, reset time.Time) {
		if !valid {
			return
		}
		if reset.After(now) && (nearest.IsZero() || reset.Before(nearest)) {
			nearest = reset
		}
		if pct < 100 {
			return
		}
		if reset.IsZero() {
			unknown = true
		} else if reset.After(now) && reset.After(until) {
			until = reset
		}
	}
	include(a.UsagePercent5h, a.UsagePercent5hValid, a.Reset5hAt)
	include(a.UsagePercent7d, a.UsagePercent7dValid, a.Reset7dAt)
	if explicitReset.After(now) {
		if explicitReset.After(until) {
			until = explicitReset
		}
	} else if unknown {
		return time.Time{}
	}
	if until.IsZero() {
		// Keep an established deadline stable across polling/rolling windows.
		// A legacy pause with no deadline can adopt a newly observed boundary.
		if a.siwcUsageLimitedLocked(now) && !a.CooldownUtil.IsZero() {
			return a.CooldownUtil
		}
		return nearest
	}
	return until
}

func (a *Account) SIWCUsageLimitUntil(now, explicitReset time.Time) time.Time {
	if a == nil {
		return explicitReset
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.siwcUsageLimitUntilLocked(now, explicitReset)
}

func (s *Store) MarkSIWCUsageLimited(a *Account, explicitReset time.Time) time.Time {
	if s == nil || a == nil {
		return explicitReset
	}
	a.usageSyncMu.Lock()
	defer a.usageSyncMu.Unlock()
	now := time.Now()
	a.mu.Lock()
	until := a.siwcUsageLimitUntilLocked(now, explicitReset)
	if a.Status == StatusError || a.healthTierLocked() == HealthTierBanned {
		a.mu.Unlock()
		return until
	}
	first := !a.siwcUsageLimitedLocked(now)
	a.siwcUsageLimitVersion++
	a.siwcUsageReset = nil
	if !first && until.Equal(a.CooldownUtil) {
		// A later rejection is still new evidence even when its deadline is
		// unchanged. An in-flight reset must not clear this newer rejection.
		a.LastRateLimitedAt = now
		a.mu.Unlock()
		return until
	}
	a.armSIWCRecoveryWarmupLocked()
	a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, until
	a.LastRateLimitedAt = now
	a.recomputeSchedulerLocked(atomic.LoadInt64(&s.maxConcurrency))
	a.mu.Unlock()
	s.persistSIWCUsagePause(a, until)
	// Wake already queued requests so none rotate through sibling grants.
	if p := a.siwcPool(); p != nil {
		p.mu.Lock()
		p.signalLocked()
		p.mu.Unlock()
	}
	if first {
		s.TriggerUsageProbeForAccountAsync(a)
	}
	return until
}

// UsageSnapshotRefreshedSince distinguishes a successful quota observation from
// a probe that returned nil after skipping work or marking an auth failure.
func (a *Account) UsageSnapshotRefreshedSince(since time.Time) bool {
	if a == nil || since.IsZero() {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.UsagePercent5hValid && !a.UsageUpdatedAt5h.Before(since) ||
		a.UsagePercent7dValid && !a.UsageUpdatedAt.Before(since)
}

// RecoverSIWCUsageAfterReset is called only after consume confirms windows_reset
// and its follow-up quota probe succeeds. Low quota from ordinary polling alone
// is not sufficient. Serialize with quota observations and SIWC rejections so a
// reset cannot erase newer failure evidence or restore a stale persisted pause.
func (s *Store) RecoverSIWCUsageAfterReset(a *Account, checkpoint SIWCUsageResetCheckpoint, probeStartedAt time.Time) bool {
	if s == nil || a == nil || checkpoint.startedAt.IsZero() || probeStartedAt.Before(checkpoint.startedAt) {
		return false
	}
	a.usageSyncMu.Lock()
	defer a.usageSyncMu.Unlock()
	return s.recoverSIWCUsageAfterReset(a, checkpoint, probeStartedAt)
}

// Caller holds usageSyncMu, including the normal serialized WHAM path.
func (s *Store) recoverSIWCUsageAfterReset(a *Account, checkpoint SIWCUsageResetCheckpoint, probeStartedAt time.Time) bool {
	a.mu.RLock()
	valid := a.Status == StatusCooldown && a.CooldownReason == SIWCUsageLimitCooldownReason &&
		a.siwcUsageLimitVersion == checkpoint.version && a.healthTierLocked() != HealthTierBanned &&
		(a.UsagePercent5hValid || a.UsagePercent7dValid)
	if a.UsagePercent5hValid {
		valid = valid && !a.UsageUpdatedAt5h.Before(probeStartedAt) && a.UsagePercent5h >= 0 && a.UsagePercent5h < 100
	}
	if a.UsagePercent7dValid {
		valid = valid && !a.UsageUpdatedAt.Before(probeStartedAt) && a.UsagePercent7d >= 0 && a.UsagePercent7d < 100
	}
	a.mu.RUnlock()
	if !valid || !s.clearUsageLimitCooldownSince(a, checkpoint.startedAt, true) {
		return false
	}
	a.mu.Lock()
	a.siwcUsageReset = nil
	a.mu.Unlock()
	if p := a.siwcPool(); p != nil {
		p.mu.Lock()
		p.signalLocked()
		p.mu.Unlock()
	}
	return true
}

// A generation distinguishes two rejections even if their clocks/deadlines are
// identical. Capture before sending consume, never after its response arrives.
type SIWCUsageResetCheckpoint struct {
	startedAt time.Time
	version   uint64
}

func (a *Account) CaptureSIWCUsageReset() SIWCUsageResetCheckpoint {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return SIWCUsageResetCheckpoint{startedAt: time.Now(), version: a.siwcUsageLimitVersion}
}

// Retain confirmed reset evidence if the immediate quota query fails. A later
// successful WHAM refresh can finish recovery without consuming another card.
// This is runtime-only evidence; ordinary polling without it remains protected.
func (s *Store) ConfirmSIWCUsageReset(a *Account, checkpoint SIWCUsageResetCheckpoint) {
	if s == nil || a == nil || checkpoint.startedAt.IsZero() {
		return
	}
	a.usageSyncMu.Lock()
	defer a.usageSyncMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.Status == StatusCooldown && a.CooldownReason == SIWCUsageLimitCooldownReason && a.siwcUsageLimitVersion == checkpoint.version {
		a.siwcUsageReset = &checkpoint
	}
}

// Called inside the serialized WHAM observation, after publishing its windows.
// Missing/low native quota is not proof that an app-specific SIWC limit ended;
// observed reset boundaries can supply a deadline without clearing it early.
func (s *Store) SyncSIWCUsageLimitReset(a *Account, observedAt time.Time) {
	if s == nil || a == nil {
		return
	}
	a.mu.RLock()
	pending := a.siwcUsageReset
	a.mu.RUnlock()
	if pending != nil && !observedAt.Before(pending.startedAt) && s.recoverSIWCUsageAfterReset(a, *pending, pending.startedAt) {
		log.Printf("[账号 %d] 已确认重置且新额度可用，解除旧 SIWC 额度暂停", a.DBID)
		return
	}
	a.mu.Lock()
	if !a.siwcUsageLimitedLocked(time.Now()) || observedAt.Before(a.LastRateLimitedAt) {
		a.mu.Unlock()
		return
	}
	until := a.siwcUsageLimitUntilLocked(time.Now(), time.Time{})
	if until.Equal(a.CooldownUtil) {
		a.mu.Unlock()
		return
	}
	a.CooldownUtil = until
	a.recomputeSchedulerLocked(atomic.LoadInt64(&s.maxConcurrency))
	a.mu.Unlock()
	s.persistSIWCUsagePause(a, until)
}

func (s *Store) persistSIWCUsagePause(a *Account, until time.Time) {
	s.fastSchedulerUpdate(a)
	s.setCachedAccountCooldown(a.DBID, SIWCUsageLimitCooldownReason, until)
	if s.db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := s.db.SetCooldown(ctx, a.DBID, SIWCUsageLimitCooldownReason, until); err != nil {
			log.Printf("[账号 %d] 保存 SIWC 额度暂停失败: %v", a.DBID, err)
		}
	}
}

// ClaimUsageLimitFailure deduplicates the executor and gateway observations of
// one upstream request, without suppressing a rejection from a different lease.
func (l *SIWCAgentLease) ClaimUsageLimitFailure() bool {
	return l == nil || l.usageLimitFailure.CompareAndSwap(false, true)
}

// PendingSIWCUsageReset permits bounded follow-up probes only for the same
// confirmed reset. New failures, disabled accounts and auth errors stop retries.
func (a *Account) PendingSIWCUsageReset(checkpoint SIWCUsageResetCheckpoint) bool {
	if a == nil || checkpoint.startedAt.IsZero() {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return atomic.LoadInt32(&a.Disabled) == 0 && a.Status == StatusCooldown &&
		a.CooldownReason == SIWCUsageLimitCooldownReason && a.healthTierLocked() != HealthTierBanned &&
		a.siwcUsageReset != nil && *a.siwcUsageReset == checkpoint && a.siwcUsageLimitVersion == checkpoint.version
}
