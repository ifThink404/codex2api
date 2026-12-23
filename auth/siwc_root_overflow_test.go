package auth

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCRootCooldownOverflowsImmediatelyWithoutWait(t *testing.T) {
	s, root := agentStoreFixture(t, 1)
	borrower := otherSIWCCapacityAccount(t, s)
	s.SetSchedulerEngine("indexed")
	s.BindSessionAffinity("root", root, "")
	root.SetCooldownUntil(time.Now().Add(10*time.Minute), SIWCUsageLimitCooldownReason)

	ctx := WithSIWCCapacitySpillover(t.Context())
	policy := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(ctx, "owner", "root", "prev-1")
	trace := &SelectionTrace{}

	started := time.Now()
	picked, _, guard := s.NextForContinuationWithDispatchGuard("root", 0, nil, nil, policy, trace)
	elapsed := time.Since(started)
	require.Same(t, borrower, picked)
	require.Equal(t, root.ID(), guard.PreservedAccountID())
	require.Equal(t, "cooldown", trace.OverflowReason())
	require.Less(t, elapsed, 100*time.Millisecond, "cooling root must overflow in 0ms without queueing")
	s.ReleaseForSessionWithGuard(picked, "root", guard)

	// When every borrower is also unavailable, indexed wait with unpinned trace
	// must return immediately instead of sleeping the 30s queue timeout.
	s.ApplyAccountEnabled(borrower.ID(), false)
	waitTrace := &SelectionTrace{}
	started = time.Now()
	waited, _, _ := s.WaitForContinuationAvailableWithDispatchGuard(ctx, "root", 30*time.Second, 0, nil, nil, policy, waitTrace)
	require.Nil(t, waited)
	require.Less(t, time.Since(started), 200*time.Millisecond, "cooling bound owner with no candidate must not sleep on indexed engine")
}

func TestSIWCRootDisabledAndCooldownOverflowReasons(t *testing.T) {
	s, root := agentStoreFixture(t, 1)
	_ = otherSIWCCapacityAccount(t, s)
	s.BindSessionAffinity("root", root, "")
	ctx := WithSIWCCapacitySpillover(t.Context())
	policy := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(ctx, "owner", "root", "")
	filter := s.WithModelCooldownFilter("model", nil)

	for _, tc := range []struct {
		name   string
		mutate func()
		want   string
	}{
		{"siwc_usage_limit", func() { root.SetCooldownUntil(time.Now().Add(time.Hour), SIWCUsageLimitCooldownReason) }, "cooldown"},
		{"model_cooldown", func() {
			root.SetCooldownUntil(time.Time{}, "")
			s.MarkModelCooldownUntil(root, "model", "rate_limited_model", time.Now().Add(time.Minute))
		}, "cooldown"},
		{"disabled", func() {
			s.ClearModelCooldown(root, "model")
			atomic.StoreInt32(&root.Disabled, 1)
		}, "disabled"},
		{"paused", func() {
			atomic.StoreInt32(&root.Disabled, 0)
			atomic.StoreInt32(&root.DispatchPaused, 1)
		}, "disabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.mutate()
			trace := &SelectionTrace{}
			picked, _, guard := s.NextForContinuationWithDispatchGuard("root", 0, nil, filter, policy, trace)
			require.NotNil(t, picked)
			require.NotEqual(t, root.ID(), picked.ID())
			require.Equal(t, root.ID(), guard.PreservedAccountID())
			require.Equal(t, tc.want, trace.OverflowReason())
			s.ReleaseForSessionWithGuard(picked, "root", guard)
		})
	}
}
