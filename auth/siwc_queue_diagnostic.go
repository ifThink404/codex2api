package auth

import (
	"context"
	"sync/atomic"
	"time"
)

// Administrator-only snapshots: no tokens, emails, request contents or raw
// affinity keys. Unlike the UI snapshot, do not copy every in-flight request.
type SIWCQueueAgentState struct {
	RegistrationID      string `json:"registration_id"`
	Inflight            int    `json:"inflight"`
	Limit               int    `json:"limit"`
	Status              string `json:"status"`
	Warmup              bool   `json:"warmup"`
	CooldownRemainingMS int64  `json:"cooldown_remaining_ms,omitempty"`
}

type SIWCQueueCapacity struct {
	PoolPresent     bool                 `json:"pool_present"`
	Agents          int                  `json:"agents"`
	Inflight        int                  `json:"inflight"`
	Capacity        int64                `json:"capacity"`
	Waiting         int                  `json:"waiting_for_agent"`
	AvailableAgents int                  `json:"available_agents"`
	AccountPaused   bool                 `json:"account_paused"`
	UsageLimited    bool                 `json:"usage_limited"`
	BindingReason   string               `json:"binding_reason,omitempty"`
	BoundAgent      *SIWCQueueAgentState `json:"bound_agent,omitempty"`
}

// Read only. Call on contended admission diagnostics, never on every frame.
// Binding resolution intentionally matches AcquireSIWCAgent, including the
// distinction between one sticky child being full and all siblings being full.
func (a *Account) SIWCQueueCapacitySnapshot(ctx context.Context, owner, session, previous, model string) *SIWCQueueCapacity {
	if a == nil {
		return nil
	}
	now := time.Now()
	a.mu.RLock()
	trial := a.siwcUsageTrialLocked(now)
	p, parent := a.siwcAgents, int(a.siwcDefaultConcurrencyLocked(1))
	d := &SIWCQueueCapacity{AccountPaused: atomic.LoadInt32(&a.DispatchPaused) != 0, UsageLimited: a.siwcUsageLimitedLocked(now)}
	a.mu.RUnlock()
	if p == nil {
		return d
	}
	parentSession, _ := ctx.Value(siwcParentSessionKey{}).(bool)
	manual, _ := ctx.Value(siwcManualTestKey{}).(bool)
	explicit, _ := ctx.Value(siwcRegistrationKey{}).(string)
	affinity, priorKey, rootKey := siwcAgentRoutingKeys(owner, session, previous, model)
	p.mu.Lock()
	defer p.mu.Unlock()
	d.PoolPresent, d.Agents, d.Inflight, d.Waiting = true, len(p.agents), p.total, p.waiters
	d.Capacity = p.capacityLocked(parent, now, manual)
	if trial && !manual {
		d.Capacity = min(d.Capacity, 1)
	}
	prior, reason, _ := p.priorForRequestLocked(affinity, priorKey, rootKey, parentSession && explicit == "", now)
	if explicit != "" {
		prior, reason = explicit, "admin_selected"
	}
	if prior != "" {
		d.BindingReason = reason
	}
	for _, child := range p.agents {
		limit := child.limitAt(parent, now)
		status := "ready"
		switch {
		case child.deleting || !child.settings.Enabled && !manual:
			status = "disabled"
		case child.credential == nil || !child.credential.PlanUsageEnabled() || child.credential.ReauthorizationRequired:
			status = "reauthorization_required"
		case now.Before(child.cooldown):
			status = "cooldown"
		case !child.supports(model):
			status = "model_unsupported"
		case child.inflight >= limit:
			status = "busy"
		case !requestIntervalReady(&child.requestInterval, now):
			status = "request_interval"
		}
		if status == "ready" {
			d.AvailableAgents++
		}
		if child.id == prior {
			d.BoundAgent = &SIWCQueueAgentState{RegistrationID: child.id, Inflight: child.inflight, Limit: limit, Status: status, Warmup: child.warming(now), CooldownRemainingMS: max(0, child.cooldown.Sub(now).Milliseconds())}
		}
	}
	return d
}
