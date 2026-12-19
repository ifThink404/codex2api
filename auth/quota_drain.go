package auth

import (
	"time"

	"github.com/codex2api/database"
)

const (
	defaultQuotaDrainPriority          int64 = database.DefaultQuotaDrainPriority
	defaultQuotaDrainIdleEscapeSeconds int   = database.DefaultQuotaDrainIdleEscapeSeconds
)

// isQuotaDrainingLocked reports whether this account has crossed the configured
// 7d soft-drain threshold and should shed fresh traffic while draining existing
// sticky sessions.
//
// The priority change also applies to accounts that remain schedulable using
// credits after their usage window is exhausted.
func (a *Account) isQuotaDrainingLocked(now time.Time) bool {
	if a == nil || a.quotaDrain7dThreshold <= 0 {
		return false
	}
	if !a.UsagePercent7dValid || a.UsagePercent7d < a.quotaDrain7dThreshold {
		return false
	}
	if !a.Reset7dAt.IsZero() && !now.Before(a.Reset7dAt) {
		return false
	}
	return true
}

// IsQuotaDrainingAt reports whether the account is in 7d quota drain at now.
func (a *Account) IsQuotaDrainingAt(now time.Time) bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.isQuotaDrainingLocked(now)
}

// IsQuotaDraining reports whether the account is currently in 7d quota drain.
func (a *Account) IsQuotaDraining() bool {
	return a.IsQuotaDrainingAt(time.Now())
}

// effectiveSchedulerPriorityLocked computes the live dispatch priority for this
// account. When draining:
//   - Accounts above drainPriority (e.g. P4/P3/P2) drop to drainPriority (P1),
//     strictly below fresh peer accounts (P2+) and strictly above fallback (P0).
//   - Accounts already at drainPriority (P1) stay at drainPriority (P1).
//   - Accounts below drainPriority (e.g. P0 fallback pool) drop 1 tier below
//     their own configured tier (P-1) so healthy peers in their tier still win
//     fresh dispatch without ever jumping UP to P1.
//
// With a drain step N > 0 every draining account instead drops N levels below
// its own priority, so it leaves its tier for peers of the same priority.
func (a *Account) effectiveSchedulerPriorityLocked(now time.Time) int64 {
	base := a.configuredSchedulerPriorityLocked()
	if !a.isQuotaDrainingLocked(now) {
		return base
	}
	if a.quotaDrainStep > 0 {
		return normalizeSchedulerPriority(base - a.quotaDrainStep)
	}
	drainPrio := normalizeSchedulerPriority(a.quotaDrainPriority)
	if base > drainPrio {
		return drainPrio
	}
	if base < drainPrio {
		return normalizeSchedulerPriority(base - 1)
	}
	return drainPrio
}

func (a *Account) effectiveSchedulerPriorityAt(now time.Time) int64 {
	if a == nil {
		return 0
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.effectiveSchedulerPriorityLocked(now)
}

// EffectiveSchedulerPriority returns the account's live dispatch priority after
// applying any active quota-drain demotion.
func (a *Account) EffectiveSchedulerPriority() int64 {
	return a.effectiveSchedulerPriorityAt(time.Now())
}

// SetQuotaDrainSettings updates all 7d quota-drain parameters atomically and
// refreshes scheduler state immediately.
func (s *Store) SetQuotaDrainSettings(threshold float64, priority int64, idleEscapeSeconds int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.quotaDrain7dThreshold = database.NormalizeQuotaDrain7dThreshold(threshold)
	s.quotaDrainPriority = database.NormalizeQuotaDrainPriority(priority)
	s.quotaDrainIdleEscapeSeconds = database.NormalizeQuotaDrainIdleEscapeSeconds(idleEscapeSeconds)
	s.mu.Unlock()
	s.recomputeAllEffectiveAutoPause()
	s.invalidateRoutingSchedulers()
}

// SetQuotaDrainStep sets how many levels a draining account drops (0 = drop
// to the drain priority instead).
func (s *Store) SetQuotaDrainStep(value int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.quotaDrainStep = database.NormalizeQuotaDrainStep(value)
	s.mu.Unlock()
	s.recomputeAllEffectiveAutoPause()
	s.invalidateRoutingSchedulers()
}

func (s *Store) GetQuotaDrainStep() int64 {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	v := s.quotaDrainStep
	s.mu.RUnlock()
	return v
}

func (s *Store) SetQuotaDrain7dThreshold(value float64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.quotaDrain7dThreshold = database.NormalizeQuotaDrain7dThreshold(value)
	s.mu.Unlock()
	s.recomputeAllEffectiveAutoPause()
	s.invalidateRoutingSchedulers()
}

func (s *Store) GetQuotaDrain7dThreshold() float64 {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	v := s.quotaDrain7dThreshold
	s.mu.RUnlock()
	return v
}

func (s *Store) SetQuotaDrainPriority(value int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.quotaDrainPriority = database.NormalizeQuotaDrainPriority(value)
	s.mu.Unlock()
	s.recomputeAllEffectiveAutoPause()
	s.invalidateRoutingSchedulers()
}

func (s *Store) GetQuotaDrainPriority() int64 {
	if s == nil {
		return defaultQuotaDrainPriority
	}
	s.mu.RLock()
	v := s.quotaDrainPriority
	s.mu.RUnlock()
	return v
}

func (s *Store) SetQuotaDrainIdleEscapeSeconds(value int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.quotaDrainIdleEscapeSeconds = database.NormalizeQuotaDrainIdleEscapeSeconds(value)
	s.mu.Unlock()
}

func (s *Store) GetQuotaDrainIdleEscapeSeconds() int {
	if s == nil {
		return defaultQuotaDrainIdleEscapeSeconds
	}
	s.mu.RLock()
	v := s.quotaDrainIdleEscapeSeconds
	s.mu.RUnlock()
	return v
}

func (s *Store) GetQuotaDrainIdleEscape() time.Duration {
	sec := s.GetQuotaDrainIdleEscapeSeconds()
	if sec <= 0 {
		return 0
	}
	return time.Duration(sec) * time.Second
}

func (s *Store) isAccountQuotaDraining(accountID int64, now time.Time) bool {
	acc := s.FindByID(accountID)
	return acc != nil && acc.IsQuotaDrainingAt(now)
}

func (s *Store) accountEffectivePriorityAt(accountID int64, now time.Time) (int64, bool) {
	acc := s.FindByID(accountID)
	if acc == nil {
		return 0, false
	}
	return acc.effectiveSchedulerPriorityAt(now), true
}
