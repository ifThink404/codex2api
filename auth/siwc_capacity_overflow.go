package auth

import "time"

// SIWCOwnerCapacityState describes execution capacity on one authorized parent.
// It does not reserve a registration or change a session binding.
type SIWCOwnerCapacityState uint8

const (
	SIWCOwnerIneligible SIWCOwnerCapacityState = iota
	SIWCOwnerAvailable
	SIWCOwnerSiblingAvailable
	SIWCOwnerParentFull
)

func (a *Account) SIWCOwnerCapacity(owner, session, previous, model string, parentSession bool) SIWCOwnerCapacityState {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.SIWCEnabled || a.siwcAgents == nil {
		return SIWCOwnerIneligible
	}
	p, limit := a.siwcAgents, int(a.siwcDefaultConcurrencyLocked(1))
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	affinity, priorKey, rootKey := siwcAgentRoutingKeys(owner, session, previous, model)
	prior, _, parentBound := p.priorForRequestLocked(affinity, priorKey, rootKey, parentSession, now)
	poolFull := int64(p.total) >= a.siwcQuotaCapacityLocked(p.capacityLocked(limit, now, false), now)
	var eligible, priorEligible, siblingFree, paced bool
	for _, child := range p.agents {
		if !child.selectable(now, false) || !child.supports(model) {
			continue
		}
		eligible = true
		free := !poolFull && child.inflight < child.limitAt(limit, now)
		if child.id == prior {
			priorEligible = true
			if free {
				return SIWCOwnerAvailable
			}
		} else if free {
			if requestIntervalReady(&child.requestInterval, now) {
				siblingFree = true
			} else {
				paced = true
			}
		}
	}
	switch {
	case !eligible || parentBound && !priorEligible:
		return SIWCOwnerIneligible
	case siblingFree && priorEligible:
		return SIWCOwnerSiblingAvailable
	case siblingFree:
		return SIWCOwnerAvailable
	case paced:
		return SIWCOwnerIneligible
	default:
		return SIWCOwnerParentFull
	}
}

// SIWCExecutionCapacityFull authorizes relaxed fork detachment only when the
// parent has exhausted its eligible registrations, including compatible siblings.
func (a *Account) SIWCExecutionCapacityFull(owner, session, previous, model string, parentSession bool) bool {
	return a.SIWCOwnerCapacity(owner, session, previous, model, parentSession) == SIWCOwnerParentFull
}
