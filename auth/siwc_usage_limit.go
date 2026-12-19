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
// bypass it. SW quota is tracked separately from native Codex WHAM windows, so
// a WHAM snapshot that was already below 100% when SW rejected does not prove
// recovery; only a confirmed reset card, an official reset of a previously
// exhausted WHAM window, or bounded cooldown expiry lifts the pause.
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
	// Consecutive rejections after an automatic expiry release (without any
	// intervening success) back off 30m -> 1h -> 2h -> 4h -> 5h, never rolling a
	// stale Reset5hAt into another multi-hour lock.
	if !a.siwcUsageAutoReleasedAt.IsZero() && a.siwcUsageAutoReleasedAt.After(a.LastRateLimitedAt) {
		return now.Add(min(siwcUsageRetryShort<<min(a.siwcUsageRetries, 4), siwcUsageWindow5h))
	}
	if a.siwcHas5hWindowLocked() {
		if a.Reset5hAt.After(now) && (!a.UsagePercent5hValid || a.UsagePercent5h >= 95) {
			return nextSIWC5hReset(a.Reset5hAt, now)
		}
		// A stale/expired Reset5hAt (or a low native WHAM window conflicting with
		// an app-specific SW limit) must not fabricate a multi-hour lock; use a
		// bounded short retry and let post-release backoff step up if SW still
		// rejects after the retry.
		return now.Add(siwcUsageRetryShort)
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
	hasExplicit := explicitReset.After(now)
	exhaustedWindow := !a.siwcConfirmedExhaustedResetLocked(now).IsZero()
	known := hasExplicit || exhaustedWindow
	if first {
		autoReleasedRetry := !a.siwcUsageAutoReleasedAt.IsZero() && a.siwcUsageAutoReleasedAt.After(a.LastRateLimitedAt)
		if !known && (a.siwcUsageTrialLocked(now) || autoReleasedRetry) {
			a.siwcUsageRetries = min(4, a.siwcUsageRetries+1)
		} else {
			a.siwcUsageRetries = 0
		}
		a.siwcUsageDeadlineKnown = known
		a.siwcUsageExplicitReset = hasExplicit
		a.siwcUsageExhaustedWindow = !hasExplicit && exhaustedWindow
	} else if known {
		a.siwcUsageDeadlineKnown = true
		if hasExplicit {
			a.siwcUsageExplicitReset = true
			a.siwcUsageExhaustedWindow = false
		} else if exhaustedWindow && !a.siwcUsageExplicitReset {
			a.siwcUsageExhaustedWindow = true
		}
	}
	a.siwcUsageAutoReleasedAt = time.Time{}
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
// A confirmed reset card lifts the pause once post-confirmation WHAM windows are
// below 100%. A pause anchored to a previously exhausted WHAM window also lifts
// when fresh WHAM shows an official early reset below 100%. When WHAM was
// already below 100% at rejection time, SW and native Codex quotas disagree:
// keep the bounded cooldown instead of unlocking on every post-429 WHAM poll.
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
	now := time.Now()
	a.mu.RLock()
	limited := a.siwcUsageLimitedLocked(now)
	stale := observedAt.Before(a.LastRateLimitedAt)
	belowFull := a.siwcAllValidWindowsBelowFullLocked()
	refreshed := a.usageSnapshotRefreshedSinceLocked(observedAt)
	officialReset := a.siwcUsageExhaustedWindow && !a.siwcUsageExplicitReset
	a.mu.RUnlock()
	if !limited || stale {
		return
	}
	if belowFull && refreshed && officialReset {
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
		log.Printf("[账号 %d] WHAM 显示已耗尽窗口提前重置，解除 SIWC 额度暂停", a.DBID)
		return
	}
	a.mu.Lock()
	now = time.Now()
	if !a.siwcUsageLimitedLocked(now) || observedAt.Before(a.LastRateLimitedAt) {
		a.mu.Unlock()
		return
	}
	until := a.siwcConfirmedExhaustedResetLocked(now)
	if until.IsZero() || a.siwcUsageExplicitReset && !until.After(a.CooldownUtil) {
		a.mu.Unlock()
		return
	}
	a.siwcUsageDeadlineKnown = true
	if !a.siwcUsageExplicitReset {
		a.siwcUsageExhaustedWindow = true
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

// ReconcileSIWCUsageLimits releases expired SIWC 5h usage-limit cooldowns and
// re-indexes them into the scheduler without depending on WHAM credentials or a
// WHAM refresh. It also shortens legacy over-long estimated pauses that have no
// confirmed exhausted window and no live future Reset5hAt (for example, pauses
// rolled forward from a days-old Reset5hAt after chatgpt_web_at expired).
func (s *Store) ReconcileSIWCUsageLimits(now time.Time) (released, shortened int) {
	if s == nil {
		return 0, 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	for _, acc := range s.accountSnapshotAccounts() {
		if acc == nil || acc.removed.Load() || atomic.LoadInt32(&acc.Disabled) != 0 || atomic.LoadInt32(&acc.DispatchPaused) != 0 {
			continue
		}
		acc.mu.RLock()
		if acc.Status != StatusCooldown || acc.CooldownReason != SIWCUsageLimitCooldownReason {
			acc.mu.RUnlock()
			continue
		}
		until := acc.CooldownUtil
		explicitReset := acc.siwcUsageExplicitReset
		weeklyExhausted := acc.rawUsageWindow7dExhaustedLocked(now)
		confirmed := !acc.siwcConfirmedExhaustedResetLocked(now).IsZero()
		nearFullLive5h := acc.UsagePercent5hValid && acc.UsagePercent5h >= 95 && acc.Reset5hAt.After(now) &&
			!acc.UsageUpdatedAt5h.IsZero() && now.Sub(acc.UsageUpdatedAt5h) <= 30*time.Minute
		lastRejected := acc.LastRateLimitedAt
		acc.mu.RUnlock()

		if weeklyExhausted {
			continue
		}
		maxUntil := until
		if until.After(now) {
			if confirmed || explicitReset {
				continue
			}
			if !lastRejected.IsZero() {
				maxUntil = lastRejected.Add(siwcUsageRetryShort)
			} else {
				maxUntil = now.Add(time.Minute)
			}
			if nearFullLive5h {
				acc.mu.RLock()
				reset5 := acc.Reset5hAt
				acc.mu.RUnlock()
				if !until.After(nextSIWC5hReset(reset5, now).Add(time.Minute)) {
					continue
				}
			}
			if maxUntil.After(now) {
				if !until.After(maxUntil) {
					continue
				}
				acc.mu.Lock()
				if acc.Status != StatusCooldown || acc.CooldownReason != SIWCUsageLimitCooldownReason ||
					!acc.CooldownUtil.Equal(until) || acc.siwcUsageExplicitReset || !acc.siwcConfirmedExhaustedResetLocked(now).IsZero() {
					acc.mu.Unlock()
					continue
				}
				previous := acc.CooldownUtil
				acc.CooldownUtil = maxUntil
				acc.siwcUsageDeadlineKnown = false
				acc.siwcUsageExhaustedWindow = false
				acc.recomputeSchedulerLocked(atomic.LoadInt64(&s.maxConcurrency))
				acc.mu.Unlock()
				s.persistSIWCUsagePause(acc, maxUntil)
				log.Printf("[账号 %d] 校正无有效耗尽窗口的 SIWC 估算冷却: %s -> %s", acc.DBID, previous.UTC().Format(time.RFC3339), maxUntil.UTC().Format(time.RFC3339))
				shortened++
				continue
			}
		}

		// Expired (or already due): if a trial lease is already running, let its
		// completion either confirm recovery or record the fresh rejection.
		if atomic.LoadInt64(&acc.ActiveRequests) > 0 {
			continue
		}
		if p := acc.siwcPool(); p != nil {
			p.mu.Lock()
			busy := p.total > 0
			p.mu.Unlock()
			if busy {
				continue
			}
		}
		observedAt := until
		if observedAt.IsZero() || now.After(observedAt) {
			observedAt = now
		}
		acc.mu.Lock()
		if acc.Status != StatusCooldown || acc.CooldownReason != SIWCUsageLimitCooldownReason ||
			!acc.CooldownUtil.Equal(until) || acc.rawUsageWindow7dExhaustedLocked(now) {
			acc.mu.Unlock()
			continue
		}
		acc.siwcUsageAutoReleasedAt = now
		acc.mu.Unlock()
		if !s.clearUsageLimitCooldownSinceMode(acc, observedAt, true, true) {
			continue
		}
		if p := acc.siwcPool(); p != nil {
			p.mu.Lock()
			p.signalLocked()
			p.mu.Unlock()
		}
		log.Printf("[账号 %d] SIWC 5h 限流冷却已到期，自动解除并恢复调度 (deadline=%s)", acc.DBID, until.UTC().Format(time.RFC3339))
		released++
	}
	return released, shortened
}

// CapSIWCUsageLimitCooldown bounds an estimated SIWC usage-limit cooldown (for
// example one triggered by an automatic 5h activation probe) when no confirmed
// exhausted window requires a longer wait.
func (s *Store) CapSIWCUsageLimitCooldown(a *Account, maxUntil time.Time) bool {
	if s == nil || a == nil || maxUntil.IsZero() {
		return false
	}
	now := time.Now()
	if !maxUntil.After(now) {
		maxUntil = now.Add(time.Minute)
	}
	a.mu.Lock()
	if !a.siwcUsageLimitedLocked(now) || !a.CooldownUtil.After(maxUntil) || !a.siwcConfirmedExhaustedResetLocked(now).IsZero() {
		a.mu.Unlock()
		return false
	}
	previous := a.CooldownUtil
	a.CooldownUtil = maxUntil
	a.siwcUsageDeadlineKnown = false
	a.siwcUsageExplicitReset = false
	a.siwcUsageExhaustedWindow = false
	a.recomputeSchedulerLocked(atomic.LoadInt64(&s.maxConcurrency))
	a.mu.Unlock()
	s.persistSIWCUsagePause(a, maxUntil)
	log.Printf("[账号 %d] 限制 SIWC 恢复探针冷却: %s -> %s", a.DBID, previous.UTC().Format(time.RFC3339), maxUntil.UTC().Format(time.RFC3339))
	return true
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
