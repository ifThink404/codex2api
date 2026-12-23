package proxy

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
)

const dispatchPerAttemptMaxWait = 30 * time.Second

type dispatchWaitBudgetKey struct{}

type dispatchWaitBudget struct {
	mu        sync.Mutex
	deadline  time.Time
	exhausted bool
	waitedMS  int64
}

func currentDispatchWaitMax() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("CODEX_SIWC_DISPATCH_WAIT_MAX_MS")); raw != "" {
		if value, err := strconv.Atoi(raw); err == nil && value >= 0 && value <= 300_000 {
			return time.Duration(value) * time.Millisecond
		}
	}
	return time.Duration(database.NormalizeSIWCDispatchWaitMaxMS(currentRuntimeSettings().SIWCDispatchWaitMaxMS)) * time.Millisecond
}

func dispatchWaitBudgetFromContext(ctx context.Context) *dispatchWaitBudget {
	if ctx == nil {
		return nil
	}
	budget, _ := ctx.Value(dispatchWaitBudgetKey{}).(*dispatchWaitBudget)
	return budget
}

func withDispatchWaitBudget(ctx context.Context, budget *dispatchWaitBudget) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if budget == nil {
		budget = &dispatchWaitBudget{}
	}
	if dispatchWaitBudgetFromContext(ctx) == budget {
		return ctx
	}
	return context.WithValue(ctx, dispatchWaitBudgetKey{}, budget)
}

func attachDispatchWaitBudget(c *gin.Context) {
	if c == nil || c.Request == nil {
		return
	}
	c.Request = c.Request.WithContext(withDispatchWaitBudget(c.Request.Context(), nil))
}

func resolveDispatchWaitBudget(ctx context.Context, exclusions *retryAccountExclusions) *dispatchWaitBudget {
	if budget := dispatchWaitBudgetFromContext(ctx); budget != nil {
		if exclusions != nil {
			exclusions.dispatchWait = budget
		}
		return budget
	}
	if exclusions != nil && exclusions.dispatchWait != nil {
		return exclusions.dispatchWait
	}
	if exclusions != nil && exclusions.sessionFailover != nil && exclusions.sessionFailover.request != nil {
		if request := exclusions.sessionFailover.request; request.Request != nil {
			if budget := dispatchWaitBudgetFromContext(request.Request.Context()); budget != nil {
				exclusions.dispatchWait = budget
				return budget
			}
		}
	}
	budget := &dispatchWaitBudget{}
	if exclusions != nil {
		exclusions.dispatchWait = budget
	}
	return budget
}

func syncDispatchWaitBudgetToRequest(c *gin.Context, budget *dispatchWaitBudget) {
	if c == nil || c.Request == nil || budget == nil {
		return
	}
	c.Request = c.Request.WithContext(withDispatchWaitBudget(c.Request.Context(), budget))
}

// waitSlice caps each scheduler queue admission by the shared request-level
// dispatch wait budget, starting that deadline on the first wait. Unlike the
// earlier #253/#288 patch, sticky root continuations (preserveBinding=true)
// are also bounded so a cooling or saturated root never stalls for 30s.
func (b *dispatchWaitBudget) waitSlice(now time.Time, perAttemptMax time.Duration) time.Duration {
	limit := min(perAttemptMax, currentDispatchWaitMax())
	if b == nil {
		return limit
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.deadline.IsZero() {
		b.deadline = now.Add(limit)
	}
	remaining := b.deadline.Sub(now)
	if remaining <= 0 {
		b.exhausted = true
		return 0
	}
	return min(remaining, perAttemptMax)
}

func (b *dispatchWaitBudget) noteWait(elapsed time.Duration) {
	if b == nil || elapsed <= 0 {
		return
	}
	b.mu.Lock()
	b.waitedMS += elapsed.Milliseconds()
	b.mu.Unlock()
}

func (b *dispatchWaitBudget) totalWaitMS() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.waitedMS
}

func (b *dispatchWaitBudget) remaining(now time.Time) (time.Duration, bool) {
	if b == nil {
		return 0, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.deadline.IsZero() {
		return 0, false
	}
	remaining := b.deadline.Sub(now)
	if remaining <= 0 {
		b.exhausted = true
		return 0, true
	}
	return remaining, false
}

func (b *dispatchWaitBudget) isExhausted() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.exhausted {
		return true
	}
	if !b.deadline.IsZero() && !time.Now().Before(b.deadline) {
		b.exhausted = true
		return true
	}
	return false
}

func dispatchWaitBudgetExhaustedForRequest(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}
	return dispatchWaitBudgetFromContext(c.Request.Context()).isExhausted()
}

func waitForContinuousPoolRetryWithinBudget(ctx context.Context, budget *dispatchWaitBudget) bool {
	if budget == nil {
		return waitForContinuousPoolRetry(ctx)
	}
	remaining, exhausted := budget.remaining(time.Now())
	if exhausted {
		return false
	}
	if remaining <= 0 || remaining >= continuousPoolRetryPollInterval {
		ok := waitForContinuousPoolRetry(ctx)
		return ok && !budget.isExhausted()
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	if ctx == nil {
		<-timer.C
		return !budget.isExhausted()
	}
	select {
	case <-timer.C:
		return !budget.isExhausted()
	case <-ctx.Done():
		return false
	}
}

func recordRequestOverflow(c *gin.Context, waitMS int64, reason string) {
	if c == nil || reason == "" {
		return
	}
	if state := usageRequestDiagnosticState(c); state != nil {
		ms := max(waitMS, 0)
		state.RootWaitMS = &ms
		if state.OverflowReason == "" || reason != "concurrency_timeout" {
			state.OverflowReason = reason
		}
	}
}

func recordSelectionTraceOverflow(c *gin.Context, ctx context.Context, budget *dispatchWaitBudget, waited time.Duration) {
	if c == nil {
		return
	}
	trace := auth.SelectionTraceFromContext(ctx)
	if trace == nil {
		trace = selectionTraceForRequest(c)
	}
	if trace == nil {
		return
	}
	if reason := trace.OverflowReason(); reason != "" {
		waitMS := max(waited.Milliseconds(), budget.totalWaitMS())
		if reason != "concurrency_timeout" && waitMS == 0 {
			// Explicitly distinguish immediate cooldown/disabled overflow (0ms).
			recordRequestOverflow(c, 0, reason)
			return
		}
		recordRequestOverflow(c, waitMS, reason)
		trace.SetOverflowReason("")
	}
}
