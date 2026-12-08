package cache

import (
	"context"
	"sync"
	"sync/atomic"

	"golang.org/x/sync/semaphore"
)

const responseContextIOParallel = 8
const responseContextIOPayloadBudget = int64(128 << 20)

// Separate read/write lanes reserve capacity for recovery during a write burst.
// This bounds concurrent heavy work and estimated payloads, not process RSS or
// bodies already owned by callers. Cancellation releases all reservations.
type responseContextAdmission struct {
	parallelLimit int
	once          sync.Once
	slots         chan struct{}
	budget        *semaphore.Weighted
	active        atomic.Int64
	waiting       atomic.Int64
	reserved      atomic.Int64
}

func (gate *responseContextAdmission) limit() int {
	if gate.parallelLimit > 0 {
		return gate.parallelLimit
	}
	return responseContextIOParallel
}

func (gate *responseContextAdmission) init() {
	gate.once.Do(func() {
		limit := gate.parallelLimit
		if limit <= 0 {
			limit = responseContextIOParallel
		}
		gate.slots = make(chan struct{}, limit)
		gate.budget = semaphore.NewWeighted(responseContextIOPayloadBudget)
	})
}

func (gate *responseContextAdmission) enter(ctx context.Context) (func(), error) {
	gate.init()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	gate.waiting.Add(1)
	select {
	case gate.slots <- struct{}{}:
		gate.waiting.Add(-1)
		gate.active.Add(1)
		return func() { gate.active.Add(-1); <-gate.slots }, nil
	case <-ctx.Done():
		gate.waiting.Add(-1)
		return nil, ctx.Err()
	}
}

func (gate *responseContextAdmission) reserve(ctx context.Context, bytes int64) (func(), error) {
	gate.init()
	// A permitted large individual history can exceed this soft budget. It
	// runs alone instead of being silently truncated or permanently blocked.
	bytes = min(max(bytes, 1), responseContextIOPayloadBudget)
	gate.waiting.Add(1)
	err := gate.budget.Acquire(ctx, bytes)
	gate.waiting.Add(-1)
	if err != nil {
		return nil, err
	}
	gate.reserved.Add(bytes)
	return func() { gate.reserved.Add(-bytes); gate.budget.Release(bytes) }, nil
}
