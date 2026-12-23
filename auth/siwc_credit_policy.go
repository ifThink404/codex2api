package auth

import (
	"time"

	"github.com/codex2api/database"
)

type SIWCCreditWindow struct {
	Valid     bool      `json:"valid"`
	Percent   float64   `json:"percent"`
	ResetAt   time.Time `json:"reset_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type SIWCCreditPolicySnapshot struct {
	Policy          database.SIWCCreditPolicyConfig `json:"policy"`
	LocalEnabled    bool                            `json:"local_enabled"`
	QuotaFull       bool                            `json:"quota_full"`
	ConditionMet    bool                            `json:"condition_met"`
	Reason          string                          `json:"reason"`
	Window5h        SIWCCreditWindow                `json:"window_5h"`
	Window7d        SIWCCreditWindow                `json:"window_7d"`
	UpstreamLimited bool                            `json:"upstream_limited"`
	UpstreamResetAt time.Time                       `json:"upstream_reset_at"`
}

func (s *Store) SIWCCreditPolicy() database.SIWCCreditPolicyConfig {
	if cfg := s.siwcCreditPolicy.Load(); cfg != nil {
		return *cfg
	}
	return database.SIWCCreditPolicyConfig{}
}

func (s *Store) SetSIWCCreditPolicy(cfg database.SIWCCreditPolicyConfig) {
	previous := s.siwcCreditPolicy.Swap(&cfg)
	if previous != nil && *previous == cfg {
		return
	}
	for _, a := range s.accountSnapshotAccounts() {
		// Rebuild local eligibility and wake waiters without upstream I/O.
		s.siwcAgentChanged(a)
		if p := a.siwcPool(); p != nil {
			p.mu.Lock()
			p.signalLocked()
			p.mu.Unlock()
		}
	}
}

func (a *Account) creditRequiresFullQuotaLocked() bool {
	if a.siwcCreditPolicy != nil {
		if cfg := a.siwcCreditPolicy.Load(); cfg != nil {
			return cfg.RequireFullQuota
		}
	}
	return false
}

func (a *Account) siwcQuotaFullLocked(now time.Time) bool {
	return a.UsagePercent5hValid && a.UsagePercent5h >= 100 && (a.Reset5hAt.IsZero() || a.Reset5hAt.After(now)) ||
		a.UsagePercent7dValid && a.UsagePercent7d >= 100 && (a.Reset7dAt.IsZero() || a.Reset7dAt.After(now))
}

func (a *Account) SIWCCreditPolicySnapshot() SIWCCreditPolicySnapshot {
	a.mu.RLock()
	defer a.mu.RUnlock()
	now := time.Now()
	v := SIWCCreditPolicySnapshot{
		LocalEnabled:    a.CreditEnabled && a.CreditSkipUsageWindow,
		QuotaFull:       a.siwcQuotaFullLocked(now),
		Window5h:        SIWCCreditWindow{a.UsagePercent5hValid, a.UsagePercent5h, a.Reset5hAt, a.UsageUpdatedAt5h},
		Window7d:        SIWCCreditWindow{a.UsagePercent7dValid, a.UsagePercent7d, a.Reset7dAt, a.UsageUpdatedAt},
		UpstreamLimited: a.siwcUsageLimitedLocked(now), UpstreamResetAt: a.CooldownUtil,
	}
	if a.siwcCreditPolicy != nil {
		if cfg := a.siwcCreditPolicy.Load(); cfg != nil {
			v.Policy = *cfg
		}
	}
	v.ConditionMet = v.LocalEnabled && (!v.Policy.RequireFullQuota || v.QuotaFull)
	switch {
	case !v.LocalEnabled:
		v.Reason = "local_disabled_no_probe"
	case !v.Policy.RequireFullQuota:
		v.Reason = "legacy"
	case !v.QuotaFull:
		v.Reason = "quota_condition_not_met"
	case v.UpstreamLimited:
		v.Reason = "upstream_limit_active"
	default:
		v.Reason = "quota_condition_met"
	}
	return v
}
