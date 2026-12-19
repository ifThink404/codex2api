package auth

import (
	"context"
	"errors"
	"log"
	"sync/atomic"
	"time"
)

// Unlike a local WHAM fence, this records an actual Subscription Sharing
// rejection. Credits, model overrides and non-WHAM cooldown clears cannot
// bypass it. A low Codex window does not prove that SW accepts requests.
const SIWCUsageLimitCooldownReason = "siwc_usage_limit"

const (
	siwcUsageWindow5h   = 5 * time.Hour
	siwcUsageRetryShort = 30 * time.Minute
)

var ErrSIWCUsageLimited = errors.New("SIWC subscription usage is paused")

func cooldownActive(reason string, until, now time.Time) bool {
	if IgnoreUnknownAccountCooldown(reason) {
		return false
	}
	return until.After(now)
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

func (a *Account) siwcHas5hWindowLocked() bool {
	if a.UsagePercent5hValid || !a.Reset5hAt.IsZero() {
		return true
	}
	switch NormalizePlanType(a.PlanType) {
	case "plus", "pro", "team":
		return true
	default:
		return false
	}
}

func (a *Account) siwcAllValidWindowsBelowFullLocked() bool {
	if !a.UsagePercent5hValid && !a.UsagePercent7dValid {
		return false
	}
	if a.UsagePercent5hValid && (a.UsagePercent5h < 0 || a.UsagePercent5h >= 100) {
		return false
	}
	if a.UsagePercent7dValid && (a.UsagePercent7d < 0 || a.UsagePercent7d >= 100) {
		return false
	}
	return true
}

func (a *Account) siwcConfirmedExhaustedResetLocked(now time.Time) time.Time {
	if a.UsagePercent7dValid && a.UsagePercent7d >= 100 && a.Reset7dAt.After(now) {
		return a.Reset7dAt
	}
	if a.UsagePercent5hValid && a.UsagePercent5h >= 100 && a.Reset5hAt.After(now) {
		return a.Reset5hAt
	}
	return time.Time{}
}

func nextSIWC5hReset(reset, now time.Time) time.Time {
	limit := now.Add(siwcUsageWindow5h)
	if reset.IsZero() {
		return limit
	}
	if !reset.After(now) {
		elapsed := now.Sub(reset)
		const maxDuration = time.Duration(1<<63 - 1)
		if elapsed >= maxDuration-siwcUsageWindow5h {
			return limit
		}
		steps := elapsed/siwcUsageWindow5h + 1
		reset = reset.Add(steps * siwcUsageWindow5h)
	}
	if reset.After(limit) {
		return limit
	}
	return reset
}

// A response without a reset cannot move an existing deadline in either
// direction. A real deadline may replace an estimate, or extend a known
// exhausted window. Never infer that an explicit SW reset is a 5h boundary.
func (a *Account) siwcUsageLimitUntilLocked(now, explicitReset time.Time) time.Time {
	until := a.siwcConfirmedExhaustedResetLocked(now)
	if explicitReset.After(now) && explicitReset.After(until) {
		until = explicitReset
	}
	if a.siwcUsageLimitedLocked(now) && (until.IsZero() ||
		a.siwcUsageDeadlineKnown && a.CooldownUtil.After(until)) {
		return a.CooldownUtil
	}
	if !until.IsZero() {
		return until
	}
	if a.siwcUsageTrialLocked(now) {
		return now.Add(min(siwcUsageRetryShort<<min(a.siwcUsageRetries, 4), siwcUsageWindow5h))
	}
	if a.usageSnapshotRefreshedSinceLocked(a.LastRateLimitedAt) && a.siwcAllValidWindowsBelowFullLocked() {
		return now.Add(siwcUsageRetryShort)
	}
	if a.siwcHas5hWindowLocked() {
		return nextSIWC5hReset(a.Reset5hAt, now)
	}
	if a.UsagePercent7dValid && a.UsagePercent7d >= 100 {
		return now.Add(siwcUsageRetryShort)
	}
	return now.Add(siwcUsageWindow5h)
}

// A finite expired rejection survives restart until one normal lease completes.
// No extra inference request is created. Caller holds Account.mu.
func (a *Account) siwcUsageTrialLocked(now time.Time) bool {
	return a.Status == StatusCooldown && a.CooldownReason == SIWCUsageLimitCooldownReason &&
		!a.CooldownUtil.IsZero() && !a.CooldownUtil.After(now)
}

func (a *Account) siwcQuotaCapacityLocked(capacity int64, now time.Time) int64 {
	if a.siwcUsageTrialLocked(now) {
		return min(capacity, 1)
	}
	return capacity
}

// Called outside the pool mutex. A prior lease, a cancelled stream, a
// different rejection or a later deadline cannot complete this recovery.
func (s *Store) confirmSIWCUsageTrial(a *Account, version uint64, until, started time.Time) {
	a.usageSyncMu.Lock()
	defer a.usageSyncMu.Unlock()
	a.mu.RLock()
	valid := !a.removed.Load() && a.siwcUsageLimitVersion == version && a.CooldownUtil.Equal(until) &&
		a.siwcUsageTrialLocked(started) && a.healthTierLocked() != HealthTierBanned
	a.mu.RUnlock()
	if valid {
		s.clearUsageLimitCooldownSince(a, started, true)
	}
}

func (a *Account) SIWCUsageLimitUntil(now, explicitReset time.Time) time.Time {
	if a == nil {
		if explicitReset.After(now) {
			return explicitReset
		}
		return now.Add(siwcUsageWindow5h)
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.siwcUsageLimitUntilLocked(now, explicitReset)
}

func (s *Store) MarkSIWCUsageLimited(a *Account, explicitReset time.Time) time.Time {
	if s == nil || a == nil {
		if now := time.Now(); explicitReset.After(now) {
			return explicitReset
		}
		return time.Now().Add(siwcUsageWindow5h)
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
	known := explicitReset.After(now) || !a.siwcConfirmedExhaustedResetLocked(now).IsZero()
	if first {
		if !known && a.siwcUsageTrialLocked(now) {
			a.siwcUsageRetries = min(4, a.siwcUsageRetries+1)
		} else {
			a.siwcUsageRetries = 0
		}
		a.siwcUsageDeadlineKnown = known
	} else if known {
		a.siwcUsageDeadlineKnown = true
	}
	a.siwcUsageLimitVersion++
	a.siwcUsageReset = nil
	if !first && until.Equal(a.CooldownUtil) {
		// A later rejection is still new evidence even when its deadline is
		// unchanged. An in-flight reset must not clear this newer rejection.
		a.LastRateLimitedAt = now
		a.mu.Unlock()
		return until
	}
	if first {
		a.armSIWCRecoveryWarmupLocked()
	}
	a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, until
	a.LastRateLimitedAt = now
	a.recomputeSchedulerLocked(atomic.LoadInt64(&s.maxConcurrency))
	a.mu.Unlock()
	// Wake already queued requests so none rotate through sibling grants.
	if p := a.siwcPool(); p != nil {
		p.mu.Lock()
		p.signalLocked()
		p.mu.Unlock()
	}
	s.persistSIWCUsagePause(a, until)
	if first {
		s.TriggerUsageProbeForAccountAsync(a)
	}
	return until
}

// UsageSnapshotRefreshedSince distinguishes a successful quota observation from
// a probe that returned nil after skipping work or marking an auth failure.
func (a *Account) UsageSnapshotRefreshedSince(since time.Time) bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.usageSnapshotRefreshedSinceLocked(since)
}

func (a *Account) usageSnapshotRefreshedSinceLocked(since time.Time) bool {
	if since.IsZero() {
		return false
	}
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
	valid := checkpoint.owner == a && !a.removed.Load() && a.Status == StatusCooldown && a.CooldownReason == SIWCUsageLimitCooldownReason &&
		(a.siwcUsageReset == nil || *a.siwcUsageReset == checkpoint && !probeStartedAt.Before(a.siwcResetConfirmedAt)) &&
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
	owner     *Account
	startedAt time.Time
	version   uint64
}

func (a *Account) CaptureSIWCUsageReset() SIWCUsageResetCheckpoint {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return SIWCUsageResetCheckpoint{owner: a, startedAt: time.Now(), version: a.siwcUsageLimitVersion}
}

// Retain confirmed reset evidence if the immediate quota query fails. A later
// successful WHAM refresh can finish recovery without consuming another card.
// This is runtime-only evidence; non-WHAM polling without it remains protected.
func (s *Store) ConfirmSIWCUsageReset(a *Account, checkpoint SIWCUsageResetCheckpoint) {
	if s == nil || a == nil || checkpoint.startedAt.IsZero() {
		return
	}
	a.usageSyncMu.Lock()
	defer a.usageSyncMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if checkpoint.owner == a && a.Status == StatusCooldown && a.CooldownReason == SIWCUsageLimitCooldownReason && a.siwcUsageLimitVersion == checkpoint.version {
		a.siwcUsageReset = &checkpoint
		a.siwcResetConfirmedAt = time.Now()
	}
}

// Called inside the serialized WHAM observation, after publishing its windows.
// Only a confirmed reset with fresh windows can lift an active SW pause.
// A genuinely exhausted window can refine an estimate or extend a known pause.
func (s *Store) SyncSIWCUsageLimitReset(a *Account, observedAt time.Time) {
	if s == nil || a == nil {
		return
	}
	if observedAt.IsZero() {
		observedAt = time.Now()
	}
	a.mu.RLock()
	pending, confirmedAt := a.siwcUsageReset, a.siwcResetConfirmedAt
	a.mu.RUnlock()
	if pending != nil && !observedAt.Before(confirmedAt) && s.recoverSIWCUsageAfterReset(a, *pending, confirmedAt) {
		log.Printf("[账号 %d] 已确认重置且新额度可用，解除旧 SIWC 额度暂停", a.DBID)
		return
	}
	a.mu.Lock()
	now := time.Now()
	if !a.siwcUsageLimitedLocked(now) || observedAt.Before(a.LastRateLimitedAt) {
		a.mu.Unlock()
		return
	}
	until := a.siwcConfirmedExhaustedResetLocked(now)
	if until.IsZero() || a.siwcUsageDeadlineKnown && !until.After(a.CooldownUtil) {
		a.mu.Unlock()
		return
	}
	a.siwcUsageDeadlineKnown = true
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
	return checkpoint.owner == a && a.quotaAutoAllowedLocked(time.Now()) && atomic.LoadInt32(&a.Disabled) == 0 && a.Status == StatusCooldown &&
		a.CooldownReason == SIWCUsageLimitCooldownReason && a.healthTierLocked() != HealthTierBanned &&
		a.siwcUsageReset != nil && *a.siwcUsageReset == checkpoint && a.siwcUsageLimitVersion == checkpoint.version
}
