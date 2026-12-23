package cache

import (
	"context"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestResponseContextAdmissionBoundsAndCancellation(t *testing.T) {
	var gate responseContextAdmission
	var exits []func()
	for range responseContextIOParallel {
		leave, err := gate.enter(t.Context())
		require.NoError(t, err)
		exits = append(exits, leave)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	_, err := gate.enter(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Zero(t, gate.waiting.Load())
	for _, exit := range exits {
		exit()
	}
	require.Zero(t, gate.active.Load())
	// One large permitted request runs alone; cancellation cannot leak budget.
	release, err := gate.reserve(t.Context(), responseContextIOPayloadBudget*2)
	require.NoError(t, err)
	require.Equal(t, responseContextIOPayloadBudget, gate.reserved.Load())
	ctx2, cancel2 := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel2()
	_, err = gate.reserve(ctx2, 1)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	release()
	require.Zero(t, gate.reserved.Load())
	release, err = gate.reserve(t.Context(), 1)
	require.NoError(t, err)
	release()
}

func TestRedisResponseContextWriteBurstKeepsRecoveryLaneAndCancellation(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 0)
	prepared := sharedTestPrepared("owner", sharedTestItems(32<<10))
	require.NoError(t, tc.SetPreparedResponseContext(t.Context(), "owner|kept", prepared, time.Minute))
	release, err := tc.responseWrites.reserve(t.Context(), responseContextIOPayloadBudget)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- tc.SetPreparedResponseContext(ctx, "owner|canceled", prepared, time.Minute) }()
	require.Eventually(t, func() bool { return tc.SharedResponseCacheStats().WriteWaiting > 0 }, time.Second, time.Millisecond)
	require.Equal(t, ResponseContextReadFound, sharedRead(t, tc, "owner|kept").Status)
	cancel()
	require.ErrorIs(t, <-result, context.Canceled)
	release()
	require.Equal(t, ResponseContextReadMiss, sharedRead(t, tc, "owner|canceled").Status)
	require.Zero(t, tc.SharedResponseCacheStats().WriteWaiting)
	require.Zero(t, tc.SharedResponseCacheStats().WriteInFlight)
	require.Zero(t, tc.SharedResponseCacheStats().IOReservedBytes)
	require.EqualValues(t, 1, tc.SharedResponseCacheStats().WriteErrors)
}
