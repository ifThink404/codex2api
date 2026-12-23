package auth

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
)

// Unlike a local WHAM fence, this records an actual Subscription Sharing
// rejection. Credits, model overrides and non-WHAM cooldown clears cannot
// bypass it. A low Codex window does not prove that SW accepts requests.
const SIWCUsageLimitCooldownReason = "siwc_usage_limit"

const (
	siwcUsageWindow5h     = 5 * time.Hour
	siwcUsageWindow7d     = 7 * 24 * time.Hour
	siwcUsageFallbackSlop = time.Minute
	siwcPlusGroupID       = 26
)

// UsageLimitFallback is for a confirmed quota rejection without a usable
// reset and without account context. Only plans known to carry a weekly-only
// quota (free / promax) use a full week; absent, unknown, and paid workspace
// plans use the 5h window so missing plan metadata never locks for 7 days.
func UsageLimitFallback(plan string) time.Duration {
	switch NormalizePlanType(plan) {
	case "free", "promax", "pro_max", "pro-max":
		return siwcUsageWindow7d
	default:
		return siwcUsageWindow5h
	}
}

func isPlusUsageGroupName(name string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(name)), "plus")
}

// Caller holds Account.mu (read or write).
func (a *Account) isPlusUsageGroupLocked() bool {
	if a == nil {
		return false
	}
	var s *Store
	for _, id := range a.GroupIDs {
		if id == siwcPlusGroupID {
			return true
		}
		if s == nil {
			s = a.proxyRouteStore.Load()
		}
		if s != nil {
			if v, ok := s.groupNames.Load(id); ok {
				if name, _ := v.(string); isPlusUsageGroupName(name) {
					return true
				}
			}
		}
	}
	return false
}

// Caller holds Account.mu (read or write).
func (a *Account) isPureSWICInferenceLocked() bool {
	return a.isSIWCLocked() && strings.TrimSpace(a.AccessToken) == "" &&
		strings.TrimSpace(a.RefreshToken) == "" && strings.TrimSpace(a.SessionToken) == ""
}

// Caller holds Account.mu (read or write).
func (a *Account) siwcUsageLimitFallbackLocked(_ time.Time) time.Duration {
	if a == nil || a.isPlusUsageGroupLocked() || a.isPureSWICInferenceLocked() {
		return siwcUsageWindow5h
	}
	return UsageLimitFallback(a.PlanType)
}

// AccountUsageLimitFallback applies the account-aware fallback for a Codex/SW
// 429 without a usable reset, optionally using the plan parsed from the body.
func AccountUsageLimitFallback(a *Account, planType string) time.Duration {
	if a == nil {
		return UsageLimitFallback(planType)
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.isPlusUsageGroupLocked() || a.isPureSWICInferenceLocked() {
		return siwcUsageWindow5h
	}
	if strings.TrimSpace(planType) == "" {
		planType = a.PlanType
	}
	return UsageLimitFallback(planType)
}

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

func (a *Account) siwcConfirmedExhaustedResetLocked(now time.Time) time.Time {
	if a.UsagePercent7dValid && a.UsagePercent7d >= 100 && a.Reset7dAt.After(now) {
		return a.Reset7dAt
	}
	if a.UsagePercent5hValid && a.UsagePercent5h >= 100 && a.Reset5hAt.After(now) {
		return a.Reset5hAt
	}
	return time.Time{}
}

const siwcWindow5hEndKey = database.SIWCWindow5hEndKey

func siwcWindowFromRow(row *database.AccountRow) time.Time {
	if end, ok := row.GetCredentialInt64(siwcWindow5hEndKey); ok && end > 0 {
		return time.UnixMilli(end)
	}
	return time.Time{}
}

func liveSIWCWindow(end, at time.Time) bool {
	return end.After(at) && !end.After(at.Add(siwcUsageWindow5h))
}

// A live, dated 5h sample can identify a window already in progress when
// an account is loaded for the first time. Never roll an old sample forward.
func (a *Account) siwcWindowEndLocked(at time.Time) time.Time {
	if liveSIWCWindow(a.siwcWindow5hEnd, at) {
		return a.siwcWindow5hEnd
	}
	if a.UsagePercent5hValid && a.UsagePercent5h > 0 && liveSIWCWindow(a.Reset5hAt, at) &&
		!a.UsageUpdatedAt5h.Before(a.Reset5hAt.Add(-siwcUsageWindow5h)) && !a.UsageUpdatedAt5h.After(at) {
		return a.Reset5hAt
	}
	return time.Time{}
}

// NoteSIWCRequestStart uses the first upstream turn, not the first 429, as
// the window origin. Reused connections, retries and siblings share one clock.
func (s *Store) NoteSIWCRequestStart(a *Account, at time.Time) {
	if s == nil || a == nil || at.IsZero() || a.removed.Load() {
		return
	}
	if a.proxyRouteStore.Load() == nil {
		a.proxyRouteStore.CompareAndSwap(nil, s)
	}
	short, _ := siwcPlusLimitSettings()
	a.mu.RLock()
	// An ordinary or pre-upgrade 5h clock already records first use.
	// Derive the legacy anchors lazily at the first rejection or rollover.
	open := a.siwcPlus.ShortStartMS == 0 && liveSIWCWindow(a.siwcWindow5hEnd, at) ||
		a.siwcPlus.recorded(at, short)
	a.mu.RUnlock()
	if open {
		return
	}
	a.mu.Lock()
	plus := a.siwcPlusPlanLocked()
	if plus && a.siwcPlus.recorded(at, short) ||
		!plus && (liveSIWCWindow(a.siwcWindow5hEnd, at) || a.siwcUsageLimitFallbackLocked(at) != siwcUsageWindow5h) {
		a.mu.Unlock()
		return
	}
	end := a.siwcWindowEndLocked(at)
	if end.IsZero() {
		end = at.Add(siwcUsageWindow5h)
	}
	end = time.UnixMilli(end.UnixMilli())
	var anchors siwcPlusState
	if plus {
		anchors = a.siwcPlusWindowLocked(at, end, short)
		a.siwcPlus = anchors
	}
	a.siwcWindow5hEnd = end
	id := a.DBID
	a.mu.Unlock()
	if s.db == nil || id <= 0 {
		return
	}
	s.db.RunBackgroundTask(func(parent context.Context) {
		ctx, cancel := context.WithTimeout(parent, 3*time.Second)
		defer cancel()
		if err := s.persistSIWCWindowStarts(ctx, a, id, at, end, anchors, short); err != nil {
			log.Printf("[账号 %d] 保存 SW 窗口失败: %v", id, err)
		}
	})
}

// Both clocks share the original asynchronous write. A delayed write must
// neither overwrite a newer cycle nor restore a previous rejection count.
func (s *Store) persistSIWCWindowStarts(ctx context.Context, a *Account, id int64, at, end time.Time, anchors siwcPlusState, short time.Duration) error {
	var prior time.Time
	var prev siwcPlusState
	fields := map[string]any{}
	err := s.db.UpdateCredentialsIfCurrent(ctx, id, fields, func(row *database.AccountRow) bool {
		prior = siwcWindowFromRow(row)
		if prior.After(end) && prior.Sub(end) >= siwcUsageWindow5h {
			return false
		}
		if !liveSIWCWindow(prior, at) || end.Before(prior) {
			fields[siwcWindow5hEndKey] = end.UnixMilli()
		}
		if anchors.WeekStartMS > 0 {
			prev = siwcPlusState(row.SIWCPlusLimitState())
			if prev.Streak > 0 && anchors.ShortStartMS < prev.ShortStartMS {
				return false
			}
			if prev.ShortStartMS-anchors.ShortStartMS >= short.Milliseconds() ||
				prev.WeekStartMS-anchors.WeekStartMS >= siwcUsageWindow7d.Milliseconds() {
				return false
			}
			if !prev.activeWeek(at) || anchors.WeekStartMS < prev.WeekStartMS {
				fields[database.SIWCWindow7dStartKey] = anchors.WeekStartMS
				if prev.WeekStartMS > 0 && prev.WeekStartMS+siwcUsageWindow7d.Milliseconds() <= at.UnixMilli() {
					fields["siwc_plus_limit_streak"] = 0
					fields[database.SIWCPlusCountedUntilKey] = 0
					fields[database.SIWCPlusWeeklyUntilKey] = 0
					fields["siwc_plus_explicit_until_ms"] = 0
				}
			}
			if !prev.activeShort(at, short) || anchors.ShortStartMS < prev.ShortStartMS {
				fields[database.SIWCPlusShortStartKey] = anchors.ShortStartMS
			}
		}
		return len(fields) > 0
	})
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.siwcWindow5hEnd.Equal(end) && liveSIWCWindow(prior, at) && prior.Before(end) {
		a.siwcWindow5hEnd = prior
	}
	if a.siwcPlus.Streak == 0 && a.siwcPlus.WeekStartMS == anchors.WeekStartMS && prev.activeWeek(at) && prev.WeekStartMS < anchors.WeekStartMS {
		a.siwcPlus.WeekStartMS = prev.WeekStartMS
	}
	if a.siwcPlus.Streak == 0 && a.siwcPlus.ShortStartMS == anchors.ShortStartMS && prev.activeShort(at, short) && prev.ShortStartMS < anchors.ShortStartMS {
		a.siwcPlus.ShortStartMS = prev.ShortStartMS
	}
	return nil
}

// A response without a reset cannot move an existing deadline in either
// direction. A real deadline may replace an estimate, or extend a known
// exhausted window. Never infer that an explicit SW reset is a 5h boundary.
func (a *Account) siwcUsageLimitLocked(now, explicitReset time.Time) (time.Time, siwcPlusState) {
	until := a.siwcConfirmedExhaustedResetLocked(now)
	if explicitReset.After(now) && explicitReset.After(until) {
		until = explicitReset
	}
	if a.siwcUsageLimitedLocked(now) && (until.IsZero() ||
		a.siwcUsageDeadlineKnown && a.CooldownUtil.After(until)) {
		return a.CooldownUtil, a.siwcPlus
	}
	if a.siwcPlusPlanLocked() {
		if until.IsZero() {
			return a.siwcPlusEstimateLocked(now)
		}
		end := a.siwcWindowEndLocked(now)
		if end.IsZero() {
			end = now.Add(siwcUsageWindow5h)
		}
		short, _ := siwcPlusLimitSettings()
		p := a.siwcPlusWindowLocked(now, end, short).cleared()
		if explicitReset.After(now) {
			p.ExplicitUntilMS = until.UnixMilli()
		}
		return until, p
	}
	if !until.IsZero() {
		return until, a.siwcPlus.cleared()
	}
	fallback := a.siwcUsageLimitFallbackLocked(now)
	if fallback == siwcUsageWindow5h {
		if end := a.siwcWindowEndLocked(now); !end.IsZero() {
			return end, a.siwcPlus.cleared()
		}
	}
	return now.Add(fallback), a.siwcPlus.cleared()
}

// A finite expired rejection survives restart until one normal lease completes.
// No extra inference request is created. Caller holds Account.mu.
func (a *Account) siwcUsageTrialLocked(now time.Time) bool {
	return (a.Status == StatusReady && a.siwcUsageTrialPending) ||
		(a.Status == StatusCooldown && a.CooldownReason == SIWCUsageLimitCooldownReason &&
			!a.CooldownUtil.IsZero() && !a.CooldownUtil.After(now))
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
	if valid && a.Status == StatusReady && a.siwcUsageTrialPending {
		a.mu.RUnlock()
		s.finishSIWCTrial(a, version)
		return
	}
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
		return now.Add(UsageLimitFallback(""))
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	until, _ := a.siwcUsageLimitLocked(now, explicitReset)
	return until
}

func (s *Store) MarkSIWCUsageLimited(a *Account, explicitReset time.Time) time.Time {
	return s.MarkSIWCUsageLimitedForLease(a, explicitReset, nil)
}

// Use the reservation start to fence late replies from sibling agents that
// were already in flight before the last counted window expired.
func (s *Store) MarkSIWCUsageLimitedForLease(a *Account, explicitReset time.Time, lease *SIWCAgentLease) time.Time {
	var started time.Time
	if lease != nil {
		started = lease.started
	}
	return s.markSIWCUsageLimitedAt(a, time.Now(), explicitReset, started)
}

func (s *Store) markSIWCUsageLimitedAt(a *Account, now, explicitReset, started time.Time) time.Time {
	if s == nil || a == nil {
		return a.SIWCUsageLimitUntil(now, explicitReset)
	}
	a.proxyRouteStore.CompareAndSwap(nil, s)
	a.usageSyncMu.Lock()
	defer a.usageSyncMu.Unlock()
	a.mu.Lock()
	until, state := a.siwcUsageLimitLocked(now, explicitReset)
	if a.Status == StatusError || a.healthTierLocked() == HealthTierBanned {
		a.mu.Unlock()
		return until
	}
	first := !a.siwcUsageLimitedLocked(now)
	explicit := explicitReset.After(now)
	known := explicit || !a.siwcConfirmedExhaustedResetLocked(now).IsZero()
	if first && !known && !started.IsZero() && a.siwcPlus.Streak > 0 && started.UnixMilli() < a.siwcPlus.CountedUntilMS && now.UnixMilli() >= a.siwcPlus.CountedUntilMS {
		prior := a.CooldownUtil
		a.mu.Unlock()
		return prior
	}
	if state.estimated(until) {
		until = time.UnixMilli(until.UnixMilli())
	}
	changed := state != a.siwcPlus
	a.siwcPlus = state
	if state.WindowEndMS > 0 && !liveSIWCWindow(a.siwcWindow5hEnd, now) {
		a.siwcWindow5hEnd = time.UnixMilli(state.WindowEndMS)
	}
	if first || known {
		a.siwcUsageDeadlineKnown = known
		a.siwcUsageExplicitReset = explicit || state.ExplicitUntilMS > 0
	}
	a.siwcUsageTrialPending = false
	a.siwcUsageLimitVersion++
	a.siwcUsageReset = nil
	if !first && !changed && until.Equal(a.CooldownUtil) {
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

// RecordSIWCManualTestSuccess accepts only an actual successful SW response.
// A newer rejection wins even if it kept the exact same reset time.
func (s *Store) RecordSIWCManualTestSuccess(a *Account, before SIWCUsageResetCheckpoint, agentOnly bool) {
	if s == nil || a == nil || before.owner != a || before.startedAt.IsZero() {
		return
	}
	a.usageSyncMu.Lock()
	defer a.usageSyncMu.Unlock()
	a.mu.RLock()
	current := !a.removed.Load() && a.SIWCEnabled && atomic.LoadInt32(&a.DispatchPaused) == 0 &&
		a.siwcUsageLimitVersion == before.version && !a.LastRateLimitedAt.After(before.startedAt) &&
		!a.LastUnauthorizedAt.After(before.startedAt)
	paused := a.Status == StatusCooldown && a.CooldownReason == SIWCUsageLimitCooldownReason
	a.mu.RUnlock()
	if !current {
		return
	}
	if paused {
		if s.clearUsageLimitCooldownSince(a, before.startedAt, true) {
			if pool := a.siwcPool(); pool != nil {
				pool.mu.Lock()
				pool.signalLocked()
				pool.mu.Unlock()
			}
		}
		return
	}
	s.finishSIWCTrial(a, before.version)
	if !agentOnly {
		s.recordManualTestSuccessLocked(a, time.Since(before.startedAt))
	}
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
	wasEstimated := a.siwcPlus.Streak > 0
	a.siwcPlus = a.siwcPlus.cleared()
	a.siwcUsageDeadlineKnown = true
	if !wasEstimated && until.Equal(a.CooldownUtil) {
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
	a.mu.RLock()
	state := a.siwcPlusSnapshotLocked()
	a.mu.RUnlock()
	s.setCachedAccountCooldownWithLimit(a.DBID, SIWCUsageLimitCooldownReason, until, state)
	if s.db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var err error
		if state != nil {
			err = s.db.SetSIWCPlusCooldown(ctx, a.DBID, SIWCUsageLimitCooldownReason, until, *state)
		} else {
			err = s.db.SetCooldown(ctx, a.DBID, SIWCUsageLimitCooldownReason, until)
		}
		if err != nil {
			log.Printf("[账号 %d] 保存 SIWC 额度暂停失败: %v", a.DBID, err)
		}
	}
}

// ReconcileSIWCUsageLimits re-indexes expired accounts without WHAM and
// converges legacy >5h fallback mis-locks to the 5h boundary. Never shorten a
// confirmed 7d exhaustion, an explicit upstream reset, or a live sharing
// deadline based on a stale window or a native balance. An expired owner
// admits only one real request until that lease succeeds.
func (s *Store) ReconcileSIWCUsageLimits(now time.Time) (released, shortened int) {
	if s == nil {
		return 0, 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	for _, a := range s.accountSnapshotAccounts() {
		if a == nil || a.removed.Load() {
			continue
		}
		a.proxyRouteStore.CompareAndSwap(nil, s)
		if s.reconcileLegacySIWCLimit(a, now) {
			shortened++
		}
		if atomic.LoadInt32(&a.Disabled) != 0 || atomic.LoadInt32(&a.DispatchPaused) != 0 || atomic.LoadInt64(&a.ActiveRequests) > 0 {
			continue
		}
		a.mu.RLock()
		eligible := a.Status == StatusCooldown && a.siwcUsageTrialLocked(now) && !a.rawUsageWindow7dExhaustedLocked(now)
		version, deadline := a.siwcUsageLimitVersion, a.CooldownUtil
		a.mu.RUnlock()
		if !eligible {
			continue
		}
		if s.releaseExpiredSIWCLimit(a, now, version, deadline) {
			released++
		}
	}
	return released, shortened
}

// A matching persisted Plus deadline can legitimately exceed five hours.
// Only apply the cap to legacy rows without that evidence.
// reconcileLegacySIWCLimit truncates an active siwc_usage_limit cooldown that
// exceeds the 5h fallback cap without a confirmed future 7d exhaustion or an
// explicit upstream reset. If the 5h boundary has already passed, it leaves the
// capped deadline expired so the normal expiry sweep releases it below.
func (s *Store) reconcileLegacySIWCLimit(a *Account, now time.Time) bool {
	a.mu.RLock()
	if a.Status != StatusCooldown || a.CooldownReason != SIWCUsageLimitCooldownReason || !a.CooldownUtil.After(now) ||
		a.healthTierLocked() == HealthTierBanned || a.siwcUsageExplicitReset || a.siwcPlus.estimated(a.CooldownUtil) ||
		a.UsagePercent7dValid && a.UsagePercent7d >= 100 && a.Reset7dAt.After(now) ||
		a.siwcUsageLimitFallbackLocked(now) != siwcUsageWindow5h {
		a.mu.RUnlock()
		return false
	}
	anchor := a.LastRateLimitedAt
	deadline := a.CooldownUtil
	confirmed5h := a.UsagePercent5hValid && a.UsagePercent5h >= 100 && a.Reset5hAt.After(now)
	reset5h := a.Reset5hAt
	a.mu.RUnlock()

	if anchor.IsZero() {
		// Postgres stores microsecond precision while the runtime cache keeps
		// nanoseconds; tolerate sub-second rounding on the same persisted deadline.
		if record, ok := s.getCachedAccountCooldown(a.DBID); ok && record.Reason == SIWCUsageLimitCooldownReason &&
			record.ResetAt.Sub(deadline).Abs() <= time.Second && !record.UpdatedAt.IsZero() {
			anchor = record.UpdatedAt
			a.mu.Lock()
			if a.LastRateLimitedAt.IsZero() && a.Status == StatusCooldown && a.CooldownReason == SIWCUsageLimitCooldownReason && a.CooldownUtil.Equal(deadline) {
				a.LastRateLimitedAt = anchor
			}
			a.mu.Unlock()
		}
	}
	if anchor.IsZero() || anchor.After(now) {
		anchor = now
	}
	capAt := anchor.Add(siwcUsageWindow5h)
	if confirmed5h {
		capAt = reset5h
	}
	if !deadline.After(capAt.Add(siwcUsageFallbackSlop)) {
		return false
	}

	a.usageSyncMu.Lock()
	defer a.usageSyncMu.Unlock()
	a.mu.Lock()
	if a.removed.Load() || a.Status != StatusCooldown || a.CooldownReason != SIWCUsageLimitCooldownReason ||
		!a.CooldownUtil.Equal(deadline) || !deadline.After(now) || a.healthTierLocked() == HealthTierBanned ||
		a.siwcUsageExplicitReset || a.siwcPlus.estimated(a.CooldownUtil) || a.UsagePercent7dValid && a.UsagePercent7d >= 100 && a.Reset7dAt.After(now) ||
		a.UsagePercent5hValid && a.UsagePercent5h >= 100 && a.Reset5hAt.After(now) != confirmed5h {
		a.mu.Unlock()
		return false
	}
	if confirmed5h {
		capAt = a.Reset5hAt
	}
	if !deadline.After(capAt.Add(siwcUsageFallbackSlop)) {
		a.mu.Unlock()
		return false
	}
	if a.LastRateLimitedAt.IsZero() && !anchor.IsZero() {
		a.LastRateLimitedAt = anchor
	}
	a.CooldownUtil = capAt
	a.siwcUsageDeadlineKnown = false
	a.siwcUsageExplicitReset = false
	a.recomputeSchedulerLocked(atomic.LoadInt64(&s.maxConcurrency))
	a.mu.Unlock()

	if capAt.After(now) {
		s.persistSIWCUsagePause(a, capAt)
	} else {
		s.fastSchedulerUpdate(a)
		s.deleteCachedAccountCooldown(a.DBID)
		if s.db != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := s.db.SetCooldown(ctx, a.DBID, SIWCUsageLimitCooldownReason, capAt); err != nil {
				log.Printf("[账号 %d] 校正 SIWC 误锁冷却失败: %v", a.DBID, err)
			}
		}
	}
	log.Printf("[账号 %d] 校正 SIWC 超 5h 误锁冷却: %s -> %s", a.DBID, deadline.Format(time.RFC3339), capAt.Format(time.RFC3339))
	return true
}

func (s *Store) releaseExpiredSIWCLimit(a *Account, now time.Time, version uint64, deadline time.Time) bool {
	a.usageSyncMu.Lock()
	defer a.usageSyncMu.Unlock()
	a.mu.RLock()
	current := !a.removed.Load() && a.siwcUsageLimitVersion == version && a.CooldownUtil.Equal(deadline) && a.healthTierLocked() != HealthTierBanned
	p := a.siwcAgents
	a.mu.RUnlock()
	if !current || atomic.LoadInt64(&a.ActiveRequests) > 0 {
		return false
	}
	if p != nil {
		p.mu.Lock()
		busy := p.total > 0
		p.mu.Unlock()
		if busy {
			return false
		}
	}
	if !s.clearUsageLimitCooldownSinceMode(a, now, true, true) {
		return false
	}
	if p != nil {
		p.mu.Lock()
		p.signalLocked()
		p.mu.Unlock()
	}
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
