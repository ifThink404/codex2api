package admin

import (
	"context"
	"sync"
	"time"
)

// displaySnapshot is a one-key, read-only admin view. Never use it for
// dispatch, rate limiting, quota enforcement or billing. Only the winning
// reader refreshes it. A slow query may finish once after the HTTP waiter
// leaves so that a short-lived reader cannot starve subsequent refreshes.
type displaySnapshot[T any] struct {
	mu      sync.Mutex
	key     string
	last    displayValue[T]
	running *displayRefresh
	retryAt time.Time
}

type displayValue[T any] struct {
	data T
	at   time.Time
}

type displayRefresh struct {
	done   chan struct{}
	cancel context.CancelFunc
}

type displayPolicy struct {
	fresh, maxAge, wait, timeout, retry time.Duration
}

const (
	displayRefreshing  = "refreshing"
	displayUnavailable = "unavailable"
	displayStale       = "stale"
)

// The key includes any reset epoch and local generation. Never borrow data
// across them, including from a refresh finishing after the reset.
func (s *displaySnapshot[T]) read(ctx context.Context, key string, p displayPolicy, load func(context.Context) (T, error)) (displayValue[T], string) {
	return s.readAt(ctx, key, p, func(shared context.Context) (displayValue[T], error) {
		at := time.Now()
		data, err := load(shared)
		return displayValue[T]{data: data, at: at}, err
	})
}

// readAt preserves the original sample time when a peer populated the cache.
func (s *displaySnapshot[T]) readAt(ctx context.Context, key string, p displayPolicy, load func(context.Context) (displayValue[T], error)) (displayValue[T], string) {
	var empty displayValue[T]
	if ctx.Err() != nil {
		return empty, displayUnavailable
	}
	s.mu.Lock()
	if s.key != key {
		if s.running != nil {
			s.running.cancel()
		}
		s.key, s.last, s.running, s.retryAt = key, empty, nil, time.Time{}
	}
	now := time.Now()
	last := s.last
	if !last.at.IsZero() && now.Sub(last.at) < p.fresh {
		s.mu.Unlock()
		return last, ""
	}
	call := s.running
	if call == nil && !now.Before(s.retryAt) {
		// Do not keep the Gin context, authentication values or a request body
		// alive while waiting for the database.
		shared, cancel := context.WithTimeout(context.Background(), p.timeout)
		call = &displayRefresh{done: make(chan struct{}), cancel: cancel}
		s.running = call
		go func() {
			defer cancel()
			value, err := load(shared)
			s.mu.Lock()
			defer s.mu.Unlock()
			defer close(call.done)
			if s.running != call {
				return
			}
			s.running = nil
			if err == nil && shared.Err() == nil && !value.at.IsZero() && time.Since(value.at) < p.maxAge {
				s.last = value
				s.retryAt = time.Time{}
				// A slow observation can already be stale on arrival. Serve it
				// with its timestamp, but never rebuild continuously under load.
				if time.Since(now) >= p.fresh {
					s.retryAt = time.Now().Add(min(p.fresh, p.retry))
				}
			} else {
				s.retryAt = time.Now().Add(p.retry)
			}
		}()
	}
	s.mu.Unlock()
	if !last.at.IsZero() && now.Sub(last.at) < p.maxAge {
		return last, displayStale
	}
	if call == nil {
		return empty, displayUnavailable
	}
	timer := time.NewTimer(p.wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return empty, displayUnavailable
	case <-timer.C:
		return empty, displayRefreshing
	case <-call.done:
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.key != key || s.last.at.IsZero() || time.Since(s.last.at) >= p.maxAge {
			return empty, displayUnavailable
		}
		if time.Since(s.last.at) >= p.fresh {
			return s.last, displayStale
		}
		return s.last, ""
	}
}
