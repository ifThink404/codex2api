package auth

import (
	"context"
	"log"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
)

// Publish the two settings together. The hot request path never reads settings
// from the database. A zero config uses the same defaults as a fresh install.
var siwcPlusConfig atomic.Uint64

func SetSIWCPlusLimitSettings(minutes, threshold int) {
	siwcPlusConfig.Store(uint64(database.NormalizeSIWCPlusCooldownMinutes(minutes))<<32 |
		uint64(database.NormalizeSIWCPlusWeeklyThreshold(threshold)))
}

func siwcPlusLimitSettings() (time.Duration, int) {
	v := siwcPlusConfig.Load()
	return time.Duration(database.NormalizeSIWCPlusCooldownMinutes(int(v>>32))) * time.Minute,
		database.NormalizeSIWCPlusWeeklyThreshold(int(uint32(v)))
}

func (a *Account) siwcPlusPlanLocked() bool {
	return NormalizePlanType(a.PlanType) == "plus" || a.isPlusUsageGroupLocked()
}

type siwcPlusState database.SIWCPlusLimitState

func (p siwcPlusState) activeWeek(at time.Time) bool {
	return p.WeekStartMS > 0 && p.WeekStartMS <= at.UnixMilli() && at.UnixMilli()-p.WeekStartMS < siwcUsageWindow7d.Milliseconds()
}

func (p siwcPlusState) weekly(until time.Time) bool {
	return p.WeeklyUntilMS > 0 && p.WeeklyUntilMS == until.UnixMilli() &&
		p.WeeklyUntilMS-p.WeekStartMS == siwcUsageWindow7d.Milliseconds()
}

func (p siwcPlusState) cleared() siwcPlusState {
	return siwcPlusState{WeekStartMS: p.WeekStartMS, ShortStartMS: p.ShortStartMS, WindowEndMS: p.WindowEndMS}
}

func (p siwcPlusState) activeShort(at time.Time, short time.Duration) bool {
	ms := at.UnixMilli()
	return p.ShortStartMS > 0 && p.ShortStartMS <= ms && ms-p.ShortStartMS < short.Milliseconds() &&
		(p.CountedUntilMS <= p.ShortStartMS || ms < p.CountedUntilMS)
}

// HTTP headers may complete out of order. A late sibling must not
// move a committed rejection into a different week or reset the streak.
func (p siwcPlusState) recorded(at time.Time, short time.Duration) bool {
	return p.Streak > 0 && at.UnixMilli() < p.ShortStartMS ||
		p.activeWeek(at) && p.activeShort(at, short)
}

// A snapshot can have been read just before the first-use write. Keep
// earlier live clocks, but do not merge counters across quota transitions.
func (p siwcPlusState) mergeSnapshot(src siwcPlusState, now time.Time) siwcPlusState {
	if !p.activeWeek(now) {
		return src
	}
	if src.WeekStartMS < p.WeekStartMS && !src.activeWeek(now) {
		return p
	}
	if p.CountedUntilMS != src.CountedUntilMS || p.ExplicitUntilMS != src.ExplicitUntilMS {
		return src
	}
	if src.WeeklyUntilMS == 0 && p.WeekStartMS < src.WeekStartMS {
		src.WeekStartMS = p.WeekStartMS
	}
	short, _ := siwcPlusLimitSettings()
	if p.activeShort(now, short) && (!src.activeShort(now, short) || p.ShortStartMS < src.ShortStartMS) {
		src.ShortStartMS = p.ShortStartMS
	}
	return src
}

func (p siwcPlusState) estimated(until time.Time) bool {
	return p.Streak > 0 && p.CountedUntilMS == until.UnixMilli() &&
		(p.weekly(until) || p.WeeklyUntilMS == 0 && p.ShortStartMS > 0 && p.CountedUntilMS > p.ShortStartMS &&
			p.CountedUntilMS-p.ShortStartMS <= siwcUsageWindow7d.Milliseconds())
}

// For a legacy parent, the first admission of an existing registration
// can predate the last 5h sample. Consult the already-loaded agents only
// once, in account -> pool lock order, never on a normal request.
func (a *Account) siwcPriorUseLocked(at, start time.Time) time.Time {
	pool := a.siwcAgents
	if pool == nil {
		return start
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	for _, agent := range pool.agents {
		first := agent.firstUsedAtMS
		if first > 0 && first < start.UnixMilli() && first > at.Add(-siwcUsageWindow7d).UnixMilli() {
			start = time.UnixMilli(first)
		}
	}
	return start
}

// Preserve the first SW use across successful short windows. A dated 7-day
// quota sample can recover an earlier start on upgrade. Never roll an expired
// window forward through idle time or treat a monthly slot as a week.
func (a *Account) siwcPlusWindowLocked(at, end time.Time, short time.Duration) siwcPlusState {
	p := a.siwcPlus
	initial := p.WeekStartMS == 0
	if !p.activeWeek(at) {
		start := at
		if initial {
			// Legacy builds only saved a 5h end. Its start is evidence of
			// earlier use even when that particular 5h window has ended.
			prior := a.siwcWindow5hEnd.Add(-siwcUsageWindow5h)
			if !prior.After(at) && prior.Add(siwcUsageWindow7d).After(at) {
				start = prior
			}
			if first := end.Add(-siwcUsageWindow5h); first.Before(start) {
				start = first
			}
			start = a.siwcPriorUseLocked(at, start)
		}
		p = siwcPlusState{WeekStartMS: start.UnixMilli()}
	}
	if p.WeeklyUntilMS == 0 && a.UsagePercent7dValid && a.UsagePercent7d > 0 && a.Window7dSeconds == int64(siwcUsageWindow7d/time.Second) &&
		a.Reset7dAt.After(at) && !a.UsageUpdatedAt.After(at) {
		start := a.Reset7dAt.Add(-siwcUsageWindow7d)
		if !a.UsageUpdatedAt.Before(start) && start.UnixMilli() < p.WeekStartMS {
			p.WeekStartMS = start.UnixMilli()
		}
	}
	if !p.activeShort(at, short) {
		start := at
		if first := end.Add(-siwcUsageWindow5h); initial && first.Add(short).After(at) {
			start = first
		}
		p.ShortStartMS = start.UnixMilli()
	}
	p.WindowEndMS = end.UnixMilli()
	return p
}

// Each expired configured pause permits one new strike. Only a real
// rejection commits this preview. Neither a sibling nor a duplicate can
// restart the timer, even if a settings change occurred during the pause.
func (a *Account) siwcPlusEstimateLocked(now time.Time) (time.Time, siwcPlusState) {
	end := a.siwcWindowEndLocked(now)
	if end.IsZero() {
		end = now.Add(siwcUsageWindow5h)
	}
	short, threshold := siwcPlusLimitSettings()
	p := a.siwcPlusWindowLocked(now, end, short)
	if p.Streak > 0 && now.UnixMilli() < p.CountedUntilMS {
		return time.UnixMilli(p.CountedUntilMS), p
	}
	p.Streak++
	p.ExplicitUntilMS = 0
	p.WeeklyUntilMS = 0
	until := time.UnixMilli(p.ShortStartMS).Add(short)
	if p.ShortStartMS == now.UnixMilli() {
		until = now.Add(short)
	}
	// Preserve an earlier dated upstream boundary for the first denial.
	// A retry at the configured deadline never waits for a later 5h anchor.
	if p.Streak == 1 && a.UsagePercent5hValid && a.UsagePercent5h > 0 && a.Reset5hAt.Equal(end) &&
		!a.UsageUpdatedAt5h.Before(end.Add(-siwcUsageWindow5h)) && !a.UsageUpdatedAt5h.After(now) && end.Before(until) {
		until = end
	}
	if p.Streak >= threshold {
		p.WeeklyUntilMS = p.WeekStartMS + siwcUsageWindow7d.Milliseconds()
		until = time.UnixMilli(p.WeeklyUntilMS)
	}
	p.CountedUntilMS = until.UnixMilli()
	return until, p
}

func (a *Account) siwcPlusSnapshotLocked() *database.SIWCPlusLimitState {
	if a.siwcPlus.WeekStartMS == 0 {
		return nil
	}
	state := database.SIWCPlusLimitState(a.siwcPlus)
	if !a.siwcWindow5hEnd.IsZero() {
		state.WindowEndMS = a.siwcWindow5hEnd.UnixMilli()
	}
	return &state
}

// Preserve the distinction between local estimates and a real upstream
// deadline. Rehydration is neither a new rejection nor a successful trial.
func (a *Account) restoreSIWCLimitSourceLocked(until time.Time) {
	p := a.siwcPlus
	a.siwcUsageExplicitReset = p.ExplicitUntilMS > 0 && p.ExplicitUntilMS == until.UnixMilli()
	a.siwcUsageDeadlineKnown = a.siwcUsageExplicitReset || !p.estimated(until)
}

// SIWCEstimatedCooldownWindow exposes the quota category, not a new
// per-duration filter. A configured short pause need not be exactly 5h.
func (a *Account) SIWCEstimatedCooldownWindow(until time.Time) string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.siwcPlus.estimated(until) {
		return ""
	}
	if a.siwcPlus.weekly(until) {
		return "7d"
	}
	return "5h"
}

// The expiry sweep can remove the cooldown row before the first real trial.
// In that case a successful lease still needs to break the persisted streak.
// Called with usageSyncMu held, outside both the account and agent locks.
func (s *Store) finishSIWCTrial(a *Account, version uint64) {
	a.mu.Lock()
	if a.removed.Load() || a.siwcUsageLimitVersion != version || a.Status != StatusReady || !a.siwcUsageTrialPending {
		a.mu.Unlock()
		return
	}
	a.siwcUsageTrialPending = false
	a.siwcPlus = a.siwcPlus.cleared()
	state := a.siwcPlusSnapshotLocked()
	a.recomputeSchedulerLocked(atomic.LoadInt64(&s.maxConcurrency))
	a.mu.Unlock()
	s.fastSchedulerUpdate(a)
	if state != nil && s.db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := s.db.ClearSIWCPlusCooldown(ctx, a.DBID, "", time.Time{}, *state); err != nil {
			log.Printf("[账号 %d] 保存 SW 恢复状态失败: %v", a.DBID, err)
		}
	}
}
