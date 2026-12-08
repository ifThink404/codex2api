package auth

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/codex2api/security"
)

// SIWC grants must remain fresh even while inference is lazy, rate-limited or
// cooling down. This loop reads cached expiry/retry times; it does not query the
// database or make requests for healthy grants. Existing per-grant leases still
// serialize maintenance, manual refresh and 401 recovery across instances.
func (s *Store) startSIWCCredentialMaintenance(ctx context.Context) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		next := make(map[int64]time.Time)
		for {
			s.maintainSIWCCredentials(ctx, next)
			select {
			case <-ctx.Done():
				return
			case <-s.stopCh:
				return
			case <-ticker.C:
			}
		}
	}()
}

func (s *Store) maintainSIWCCredentials(ctx context.Context, next map[int64]time.Time) {
	now := time.Now()
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, a := range s.accountSnapshotAccounts() {
		if ctx.Err() != nil {
			break
		}
		if a.removed.Load() || !a.IsSIWC() || now.Before(next[a.ID()]) || !a.siwcRefreshDue(now) {
			continue
		}
		next[a.ID()] = now.Add(credentialRefreshRetryInterval)
		sem <- struct{}{}
		wg.Add(1)
		go func(a *Account) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := s.refreshSIWCAgents(ctx, a, false); err != nil && ctx.Err() == nil {
				log.Printf("[账号 %d] SIWC 凭据自动刷新失败: %s", a.ID(), security.SanitizeLog(err.Error()))
			}
		}(a)
	}
	wg.Wait()
	for id, at := range next {
		if !at.After(time.Now()) {
			delete(next, id)
		}
	}
}

func (a *Account) siwcRefreshDue(now time.Time) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if p := a.siwcAgents; p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, child := range p.agents {
			v := child.credential
			if !child.deleting && v != nil && v.RefreshToken != "" && !v.ReauthorizationRequired &&
				!now.Before(v.RefreshRetryAfter) && v.ExpiresAt.Before(now.Add(siwcRefreshAhead)) {
				return true
			}
		}
		return false
	}
	return a.SIWCRegistrationID != "" && a.SIWCExpiresAt.Before(now.Add(siwcRefreshAhead))
}
