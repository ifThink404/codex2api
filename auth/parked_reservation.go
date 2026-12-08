package auth

import (
	"context"
	"sync/atomic"
)

// ParkedReservation transfers ownership of an already-selected live slot. Once
// parked, the caller must not Release it unless Resume returns an account.
// The token is single-use and bound to the same in-memory account instance.
type ParkedReservation struct {
	store   *Store
	account *Account
	used    atomic.Bool
}

func (s *Store) ParkReservation(account *Account) *ParkedReservation {
	p := &ParkedReservation{store: s, account: account}
	s.Release(account)
	return p
}

func (p *ParkedReservation) Resume(apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy, traces ...*SelectionTrace) *Account {
	return p.resume(nil, apiKeyID, exclude, filter, policy, traces...)
}

// ResumeWhenAvailable waits only for capacity on the same account. A changed
// account identity, API key, group, or eligibility still ends the reservation.
func (p *ParkedReservation) ResumeWhenAvailable(ctx context.Context, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy, traces ...*SelectionTrace) *Account {
	return p.resume(ctx, apiKeyID, exclude, filter, policy, traces...)
}

func (p *ParkedReservation) resume(ctx context.Context, apiKeyID int64, exclude map[int64]bool, filter AccountFilter, policy DispatchPolicy, traces ...*SelectionTrace) *Account {
	if p == nil || p.store == nil || p.account == nil || !p.used.CompareAndSwap(false, true) || (ctx != nil && ctx.Err() != nil) {
		return nil
	}
	policy.resumeReservation = true
	// Empty sessionKey prevents reclaiming an unrelated buffered reservation.
	exact := func(a *Account) bool { return a == p.account && (filter == nil || filter(a)) }
	take := func() (*Account, bool) {
		return p.store.takeByIDModeWithCapacity(p.account.ID(), apiKeyID, exclude, exact, false, "", policy, 0, traces...)
	}
	account, busy := take()
	if !busy || ctx == nil {
		return account
	}
	hub := p.store.schedulerAvailabilityHub()
	release := hub.addWaiter()
	defer release()
	for ctx.Err() == nil {
		changed, _ := hub.subscribe()
		if account, busy = take(); !busy {
			return account
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		}
	}
	return nil
}
