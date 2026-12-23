package auth

import (
	"context"
	"errors"
	"time"
)

// Routing is immutable request state, not a property of the parent account.
// The parent remains the authorization/quota owner; its registrations each
// have their own eligible models, affinity, cooldown and execution capacity.
type siwcDispatchIdentity struct {
	owner, session, previous string
	parentSession            bool
	spillover                bool
	applies                  AccountFilter
}

func (p DispatchPolicy) WithSIWCIdentity(ctx context.Context, owner, session, previous string, applies ...AccountFilter) DispatchPolicy {
	parent := false
	if ctx != nil {
		parent, _ = ctx.Value(siwcParentSessionKey{}).(bool)
	}
	p.siwc = &siwcDispatchIdentity{owner: owner, session: session, previous: previous, parentSession: parent, spillover: SIWCCapacitySpillover(ctx)}
	if len(applies) > 0 {
		p.siwc.applies = applies[0]
	}
	return p
}

func siwcAgentRoutingKeys(owner, session, previous, model string) (affinity, priorKey, rootKey string) {
	if session != "" {
		affinity = siwcBindingKey(owner, "session", session, model)
		rootKey = siwcBindingKey(owner, "root_session", session)
	}
	if previous != "" {
		priorKey = siwcBindingKey(owner, "response", previous)
	}
	return
}

func (p *siwcAgentPool) priorForRequestLocked(affinity, priorKey, rootKey string, parentSession bool, now time.Time) (prior, reason string, parentBound bool) {
	reason = "least_occupied"
	for _, key := range []string{affinity, priorKey} {
		if b := p.bindings[key]; key != "" && (b.active > 0 || now.Before(b.until)) {
			prior, reason = b.id, "sticky_session"
			if key == priorKey {
				reason = "previous_response"
			}
		}
	}
	if parentSession && rootKey != "" {
		if b := p.bindings[rootKey]; b.id != "" && (b.active > 0 || now.Before(b.until)) {
			prior, reason, parentBound = b.id, "parent_session", true
		}
	}
	return
}

func (a *Account) siwcRequestCapacity(policy DispatchPolicy) bool {
	checkInterval := true
	if routing := policy.siwc; routing != nil && routing.applies != nil && !routing.applies(a) {
		// A SIWC-imported account may deliberately serve a native/BPS route.
		// Preserve its old aggregate gate; do not apply SIWC model/agent pins.
		policy = DispatchPolicyStandard
		checkInterval = false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.SIWCEnabled || a.siwcAgents == nil {
		return true
	}
	p, limit := a.siwcAgents, int(a.siwcDefaultConcurrencyLocked(1))
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if int64(p.total) >= a.siwcQuotaCapacityLocked(p.capacityLocked(limit, now, false), now) {
		return false
	}
	prior, parentBound := "", false
	spillover := policy.siwc != nil && policy.siwc.spillover
	if routing := policy.siwc; routing != nil {
		affinity, previous, root := siwcAgentRoutingKeys(routing.owner, routing.session, routing.previous, policy.Model())
		prior, _, parentBound = p.priorForRequestLocked(affinity, previous, root, routing.parentSession, now)
	}
	for _, child := range p.agents {
		if child.id == prior && child.selectable(now, false) && child.supports(policy.Model()) {
			if child.inflight < child.limitAt(limit, now) {
				return true
			}
			if !spillover {
				return false
			}
			break
		}
	}
	if parentBound && !spillover {
		return false
	}
	for _, child := range p.agents {
		if child.selectable(now, false) && child.supports(policy.Model()) && child.inflight < child.limitAt(limit, now) {
			if checkInterval && !requestIntervalReady(&child.requestInterval, now) {
				policy.intervalRejected()
				continue
			}
			return true
		}
	}
	return false
}

var ErrSIWCAgentBusy = errors.New("SIWC selected agent has no execution capacity")

type siwcCapacitySpilloverKey struct{}

// In-process admission policy, never read from an untrusted HTTP header.
func WithSIWCCapacitySpillover(ctx context.Context) context.Context {
	return context.WithValue(ctx, siwcCapacitySpilloverKey{}, true)
}

func SIWCCapacitySpillover(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(siwcCapacitySpilloverKey{}).(bool)
	return v
}

func (p DispatchPolicy) AllowsSIWCCapacitySpillover() bool { return p.siwc != nil && p.siwc.spillover }

type siwcImmediateAdmissionKey struct{}

// The indexed selector checks capacity before reserving a parent slot. If a
// concurrent request takes the last agent slot afterwards, never turn that
// race into a 30-second queue holding another registration's parent capacity.
func WithSIWCImmediateAdmission(ctx context.Context) context.Context {
	return context.WithValue(ctx, siwcImmediateAdmissionKey{}, true)
}
