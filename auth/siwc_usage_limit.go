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
// bypass it; only a fresh WHAM snapshot below 100% or a confirmed reset can.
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

// Never return a zero deadline: an unknown reset must not become a permanent
// pause. Confirmed exhausted future windows keep their observed boundaries;
// stale or missing 5h snapshots roll forward by 5h steps capped at now+5h, and
// repeated rejections without a newer WHAM snapshot retry after 30m.
func (a *Account) siwcUsageLimitUntilLocked(now, explicitReset time.Time) time.Time {
	weeklyExhausted := a.UsagePercent7dValid && a.UsagePercent7d >= 100
	if explicitReset.After(now) {
		if a.siwcHas5hWindowLocked() && !weeklyExhausted {
			if limit := now.Add(siwcUsageWindow5h); explicitReset.After(limit) {
				return limit
			}
		}
		return explicitReset
	}
	if until := a.siwcConfirmedExhaustedResetLocked(now); !until.IsZero() {
		return until
	}
	refreshed := a.usageSnapshotRefreshedSinceLocked(a.LastRateLimitedAt)
	if a.CooldownReason == SIWCUsageLimitCooldownReason && !a.LastRateLimitedAt.IsZero() && !refreshed {
		return now.Add(siwcUsageRetryShort)
	}
	if refreshed && a.siwcAllValidWindowsBelowFullLocked() {
		return now.Add(siwcUsageRetryShort)
	}
	if a.siwcHas5hWindowLocked() {
		return nextSIWC5hReset(a.Reset5hAt, now)
	}
	if weeklyExhausted {
		return now.Add(siwcUsageRetryShort)
	}
	return now.Add(siwcUsageWindow5h)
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
// This is runtime-only evidence; non-WHAM polling without it remains protected.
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
// A confirmed reset or a fresh WHAM snapshot with every valid window below 100%
// lifts the pause; otherwise exhausted boundaries recompute a bounded deadline.
func (s *Store) SyncSIWCUsageLimitReset(a *Account, observedAt time.Time) {
	if s == nil || a == nil {
		return
	}
	if observedAt.IsZero() {
		observedAt = time.Now()
	}
	a.mu.RLock()
	pending := a.siwcUsageReset
	a.mu.RUnlock()
	if pending != nil && !observedAt.Before(pending.startedAt) && s.recoverSIWCUsageAfterReset(a, *pending, pending.startedAt) {
		log.Printf("[账号 %d] 已确认重置且新额度可用，解除旧 SIWC 额度暂停", a.DBID)
		return
	}
	now := time.Now()
	a.mu.RLock()
	limited := a.siwcUsageLimitedLocked(now)
	stale := observedAt.Before(a.LastRateLimitedAt)
	belowFull := a.siwcAllValidWindowsBelowFullLocked()
	a.mu.RUnlock()
	if !limited || stale {
		return
	}
	if belowFull {
		if !s.clearUsageLimitCooldownSince(a, observedAt, true) {
			return
		}
		a.mu.Lock()
		a.siwcUsageReset = nil
		a.mu.Unlock()
		if p := a.siwcPool(); p != nil {
			p.mu.Lock()
			p.signalLocked()
			p.mu.Unlock()
		}
		log.Printf("[账号 %d] WHAM 显示窗口已重置，解除 SIWC 额度暂停", a.DBID)
		return
	}
	a.mu.Lock()
	now = time.Now()
	if !a.siwcUsageLimitedLocked(now) || observedAt.Before(a.LastRateLimitedAt) {
		a.mu.Unlock()
		return
	}
	until := a.siwcUsageLimitUntilLocked(now, time.Time{})
	if a.siwcConfirmedExhaustedResetLocked(now).IsZero() && a.CooldownUtil.After(now) && until.After(a.CooldownUtil) {
		until = a.CooldownUtil
	}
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
