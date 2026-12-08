package auth

import (
	"context"
	"log"
	"sync"
	"time"
)

type accessDeniedRTOnlyKey struct{}

type codexAccessDeniedRecovery struct {
	mu    sync.Mutex
	queue chan int64
	next  map[int64]time.Time
}

// RequestCodexAccessDeniedRefresh queues native parent RT recovery without
// blocking inference. All children share the parent's DB ID and durable window.
func (s *Store) RequestCodexAccessDeniedRefresh(a *Account) bool {
	if s == nil || s.db == nil || !hasNativeRecoveryRT(a) {
		return false
	}
	id, now := a.ID(), time.Now()
	if id <= 0 {
		return false
	}
	if s.backgroundCtx != nil && s.backgroundCtx.Err() != nil {
		return false
	}
	c := &s.accessDeniedRecovery
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.queue == nil {
		c.queue = make(chan int64, 128)
		c.next = make(map[int64]time.Time)
		started := false
		for i := 0; i < 2; i++ {
			started = s.startDBBackgroundTask(s.runAccessDeniedRecoveryWorker) || started
		}
		if !started {
			c.queue = nil
			return false
		}
	}
	if c.next[id].After(now) {
		return false
	}
	if len(c.next) >= 4096 {
		for key, until := range c.next {
			if !until.After(now) {
				delete(c.next, key)
			}
		}
		if len(c.next) >= 4096 {
			return false
		}
	}
	select {
	case c.queue <- id:
		c.next[id] = now.Add(time.Hour)
		return true
	default:
		return false // bounded queue; a later rejection can enqueue again
	}
}

func hasNativeRecoveryRT(a *Account) bool {
	if a == nil || a.removed.Load() || !a.HasCodexOAuth() || a.IsRelayStyle() {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.RefreshToken != ""
}

func (s *Store) runAccessDeniedRecoveryWorker(dbCtx context.Context) {
	ctx, cancel := context.WithCancel(dbCtx)
	defer cancel()
	if s.backgroundCtx != nil {
		stop := context.AfterFunc(s.backgroundCtx, cancel)
		defer stop()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-s.accessDeniedRecovery.queue:
			if ctx.Err() != nil {
				return
			}
			s.runAccessDeniedRecovery(ctx, id)
		}
	}
}

func (s *Store) runAccessDeniedRecovery(parent context.Context, id int64) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	a := s.FindByID(id)
	if !hasNativeRecoveryRT(a) {
		return
	}
	claimed, next, err := s.db.ClaimCodexAccessDeniedRefresh(ctx, id, time.Now())
	s.accessDeniedRecovery.mu.Lock()
	if err != nil {
		next = time.Now().Add(time.Minute)
	}
	s.accessDeniedRecovery.next[id] = next
	s.accessDeniedRecovery.mu.Unlock()
	if err != nil {
		log.Printf("[账号 %d] access_denied 主号凭据恢复未执行：限频记录不可用", id)
		return
	}
	if !claimed {
		return
	}
	// Preserve the native refresh lease, proxy purpose and credential persistence,
	// but prohibit its normal retry loop and Session fallback for this trigger.
	ctx = context.WithValue(ctx, accessDeniedRTOnlyKey{}, true)
	err = s.refreshProviderAccountWithOptions(ctx, a, true)
	result := "succeeded"
	if err != nil {
		result = "failed"
	}
	log.Printf("[账号 %d] access_denied 主号 Codex RT 恢复：%s；一小时内不重复触发", id, result)
	saveCtx, saveCancel := context.WithTimeout(parent, 3*time.Second)
	defer saveCancel()
	_ = s.db.FinishCodexAccessDeniedRefresh(saveCtx, id, next, err == nil)
}
