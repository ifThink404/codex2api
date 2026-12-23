package auth

import (
	"context"
	"log"
	"time"
)

// Lifecycle writes retain their order without holding the account, pool or
// scheduler mutex over storage I/O. Only transitions enqueue work; ordinary
// admissions and completions do not allocate jobs or start goroutines.
type siwcWarmupWrite struct {
	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	next      *siwcWarmupWrite
	run       func(context.Context) error
	err       error // published by closing done
	operation string
	queuedAt  time.Time
}

func (p *siwcAgentPool) enqueueWarmupWriteLocked(ctx context.Context, operation string, run func(context.Context) error) *siwcWarmupWrite {
	ctx, cancel := context.WithCancel(ctx)
	w := &siwcWarmupWrite{ctx: ctx, cancel: cancel, done: make(chan struct{}), run: run, operation: operation, queuedAt: time.Now()}
	if p.warmupWriteTail != nil {
		p.warmupWriteTail.next = w
	} else {
		p.warmupWriteHead = w
		go p.flushWarmupWrites()
	}
	p.warmupWriteTail = w
	return w
}

func (p *siwcAgentPool) flushWarmupWrites() {
	for {
		p.mu.Lock()
		w, accountID := p.warmupWriteHead, p.warmupAccountID
		p.mu.Unlock()
		started := time.Now()
		// run also performs local cleanup on cancellation. No runtime lock is
		// held here, including while a canceled database driver is unwinding.
		ctx, cancel := context.WithTimeout(w.ctx, 2*time.Second)
		w.err = w.run(ctx)
		cancel()
		if w.err != nil && w.ctx.Err() == nil {
			log.Printf("[SIWC] persist warmup state: account_id=%d operation=%s error=%v", accountID, w.operation, w.err)
		}
		if elapsed := time.Since(w.queuedAt); elapsed >= 250*time.Millisecond {
			log.Printf("[SIWC] warmup state write: account_id=%d operation=%s queue_ms=%d storage_ms=%d failed=%t", accountID, w.operation, started.Sub(w.queuedAt).Milliseconds(), time.Since(started).Milliseconds(), w.err != nil)
		}
		p.mu.Lock()
		p.warmupWriteHead = w.next
		empty := p.warmupWriteHead == nil
		if empty {
			p.warmupWriteTail = nil
		}
		close(w.done)
		p.mu.Unlock()
		w.cancel()
		if empty {
			return
		}
	}
}

// A scheduler update can wait for accountMutationMu. Keep it out of the writer
// so an account mutation waiting for another write cannot form a lock cycle.
// Coalesce bursts into one notifier per pool instead of one per transition.
func (p *siwcAgentPool) notifyWarmupChangedLocked() {
	if p.warmupExpired == nil || p.warmupStopped {
		return
	}
	p.warmupNotifyAgain = true
	if p.warmupNotifyRunning {
		return
	}
	p.warmupNotifyRunning = true
	go func() {
		for {
			p.mu.Lock()
			if !p.warmupNotifyAgain || p.warmupStopped {
				p.warmupNotifyRunning = false
				p.mu.Unlock()
				return
			}
			p.warmupNotifyAgain = false
			changed := p.warmupExpired
			p.mu.Unlock()
			changed()
		}
	}()
}

func (w *siwcWarmupWrite) wait(ctx context.Context) error {
	if w == nil {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-w.ctx.Done():
		// Completion cancels the storage context too; prefer its actual result.
		select {
		case <-w.done:
		default:
			return w.ctx.Err()
		}
	case <-w.done:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return w.err
}

// One retry timer per parent. A failed write keeps the latest in-memory cap and
// deadline; model requests never wait for this timer or receive its errors.
func (p *siwcAgentPool) scheduleWarmupRetryLocked() {
	if p.warmupRetryTimer != nil || p.warmupStopped {
		return
	}
	p.warmupRetryTimer = time.AfterFunc(time.Second, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.warmupRetryTimer = nil
		if p.warmupStopped {
			return
		}
		for _, a := range p.agents {
			if a.warmupDirty && a.warmupWrites == 0 {
				p.queueWarmupStateLocked(a)
			}
		}
	})
}
