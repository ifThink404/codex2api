package auth

import "github.com/codex2api/database"

// SetDispatchWeightPolicy applies the weighted-mode tunables and refreshes
// every account's dispatch score.
func (s *Store) SetDispatchWeightPolicy(policy database.DispatchWeightPolicy) {
	if s == nil {
		return
	}
	if policy.Validate() != nil {
		policy = database.DefaultDispatchWeightPolicy()
	}
	s.mu.Lock()
	s.dispatchPolicy = &policy
	s.mu.Unlock()
	if scheduler := s.getFastScheduler(); scheduler != nil {
		scheduler.SetDispatchMinWeight(policy.MinWeight)
	}
	s.recomputeAllEffectiveAutoPause()
	s.invalidateRoutingSchedulers()
}

// GetDispatchWeightPolicy returns a copy of the active policy.
func (s *Store) GetDispatchWeightPolicy() database.DispatchWeightPolicy {
	p := s.dispatchWeightPolicySnapshot()
	out := *p
	out.UsageRules = append([]database.DispatchUsageRule{}, p.UsageRules...)
	return out
}

func (s *Store) dispatchWeightPolicySnapshot() *database.DispatchWeightPolicy {
	if s == nil {
		def := database.DefaultDispatchWeightPolicy()
		return &def
	}
	s.mu.RLock()
	p := s.dispatchPolicy
	s.mu.RUnlock()
	if p == nil {
		def := database.DefaultDispatchWeightPolicy()
		return &def
	}
	return p
}

// dispatchWeightedLocked reports whether the weighted scheduler mode is
// active for the account's scheduler snapshot.
func (a *Account) dispatchWeightedLocked() bool {
	return a.dispatchWeighted && a.dispatchPolicy != nil
}

// dispatchUsageMultiplierLocked returns the usage-rule multiplier for the
// dispatch score. The other scheduler modes ignore the rules.
//
// Accounts whose usage window is covered by credits still apply the rules:
// credits only decide whether the account stays usable once a window is
// full, and the usage percentage is still the real consumption to weigh by.
func (a *Account) dispatchUsageMultiplierLocked() float64 {
	if !a.dispatchWeightedLocked() {
		return 1
	}
	return a.dispatchPolicy.UsageMultiplier(a.UsagePercent5h, a.UsagePercent5hValid, a.UsagePercent7d, a.UsagePercent7dValid)
}
