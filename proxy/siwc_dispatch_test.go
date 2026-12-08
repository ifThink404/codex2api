package proxy

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCRequestDispatchUsesSiblingBeforeReportingExhaustion(t *testing.T) {
	e, a, _, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	e.store.SetSchedulerEngine("indexed")
	limit := int64(1)
	require.True(t, e.store.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &limit, nil))
	c, body := siwcForkShapeContext(t.Context(), testRootSessionA, testLeafSessionA)
	h.bindResponseIdentity(c, requestSessionIdentity{affinityID: testRootSessionA}, body)
	binding := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
	first, err := e.store.AcquireSIWCAgent(t.Context(), a, binding.owner, binding.session, "", "gpt-6-astra")
	require.NoError(t, err)
	defer first.Close()
	policy := dispatchPolicyForSIWCRequest(c, "gpt-6-astra", body)
	selected := e.store.NextExcludingWithDispatch(101, nil, nil, policy)
	if selected != nil {
		e.store.Release(selected)
	}
	require.Same(t, a, selected, "busy bound agent must not hide an available sibling")
	require.Zero(t, a.GetActiveRequests())
	otherContext, otherBody := siwcForkShapeContext(t.Context(), testRootSessionB, testRootSessionB)
	h.bindResponseIdentity(otherContext, requestSessionIdentity{affinityID: testRootSessionB}, otherBody)
	other := e.store.NextExcludingWithDispatch(101, nil, nil, dispatchPolicyForSIWCRequest(otherContext, "gpt-6-astra", otherBody))
	require.Same(t, a, other, "an independent session can still use the second registration")
	e.store.Release(other)
	second, err := e.store.AcquireSIWCAgent(auth.WithSIWCImmediateAdmission(c.Request.Context()), a, binding.owner, binding.session, "", "gpt-6-astra")
	require.NoError(t, err)
	defer second.Close()
	require.NotEqual(t, first.RegistrationID, second.RegistrationID)

	// The raw executor still reports exhaustion when ALL siblings are occupied;
	// handler admission owns bounded local reselection before upstream execution.
	ctx, cancel := context.WithTimeout(c.Request.Context(), time.Second)
	defer cancel()
	resp, err := ExecuteSIWCRequest(ctx, a, body, "proxy-a")
	require.Nil(t, resp)
	var gatewayError *Error
	require.True(t, errors.As(err, &gatewayError))
	require.Equal(t, "session_capacity_busy", gatewayError.Code)
	require.Equal(t, 503, gatewayError.HTTPStatus)
	require.False(t, IsRetryableError(err))
	require.False(t, isRetryableRequestErrorForContext(ctx, err, database.ContinuousRetryPolicy{Enabled: true, CatchAll: true}))
	require.Zero(t, gatewayError.UpstreamStatusCode())
	require.NoError(t, ctx.Err())
	_, waiting := a.SIWCAgentSnapshots()
	require.Zero(t, waiting)
	second.Close()

	// The same stored account can also serve a deliberately pinned BPS route.
	// Its dispatch must not inherit the unrelated SIWC agent's busy state.
	a.RefreshToken, a.CodexBPS = "mock-native-refresh", true
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), codexRouteFloorKey{}, "bps"))
	bps := e.store.NextExcludingWithDispatch(101, nil, nil, dispatchPolicyForSIWCRequest(c, "gpt-6-astra", body))
	require.Same(t, a, bps)
	e.store.Release(bps)
}
