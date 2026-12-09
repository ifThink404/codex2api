package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var ErrSIWCAgentInUse = errors.New("SIWC 智能体仍有请求占用，请稍后重试")

// The reservation fences new leases without holding pool locks during DB I/O.
// Existing inference is never cut off by deleting a row from the admin list.
func (s *Store) DeleteSIWCAgent(ctx context.Context, accountID int64, id string) (deleted bool, err error) {
	a := s.FindByID(accountID)
	if a == nil {
		if err := s.LoadAccountByID(ctx, accountID); err != nil {
			return false, err
		}
		a = s.FindByID(accountID)
	}
	if a == nil || !a.IsSIWC() {
		return false, sql.ErrNoRows
	}
	a.siwcAdminMu.Lock()
	defer a.siwcAdminMu.Unlock()
	p := a.siwcPool()
	if p == nil {
		return false, sql.ErrNoRows
	}
	p.mu.Lock()
	var target *siwcAgent
	for _, child := range p.agents {
		if child.id == id {
			target = child
			break
		}
	}
	if target != nil && (target.inflight > 0 || target.deleting) {
		p.mu.Unlock()
		return false, ErrSIWCAgentInUse
	}
	if target != nil {
		target.deleting = true
		p.signalLocked()
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		if deleted {
			for i, child := range p.agents {
				if child.id == id {
					p.agents = append(p.agents[:i], p.agents[i+1:]...)
					assignSIWCAgentRouteIndices(p.agents, p.primaryID)
					break
				}
			}
			for key, binding := range p.bindings {
				if binding.id == id {
					delete(p.bindings, key)
				}
			}
		} else if target != nil {
			target.deleting = false
		}
		p.signalLocked()
		p.mu.Unlock()
		if deleted {
			notifySIWCAgentTransportCleanup(id)
		}
		if deleted && err != nil {
			// A failed reload must not retain the deleted default's cached token.
			a.mu.Lock()
			if a.SIWCRegistrationID == id {
				a.SIWCRegistrationID, a.SIWCAccessToken = "", ""
				a.SIWCRevision, a.SIWCGranted = 0, false
				a.SIWCExpiresAt = time.Time{}
			}
			a.mu.Unlock()
		}
		s.siwcAgentChanged(a)
	}()
	if err := s.db.DeleteSIWCAgent(ctx, accountID, id); err != nil {
		return false, err
	}
	// Report a committed delete as such even if a subsequent reload fails.
	return true, s.reloadSIWCAccountLocked(ctx, accountID, a)
}
