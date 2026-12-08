package proxy

import (
	"context"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

// Root affinity selects the agent; the leaf thread selects the WS conversation.
// This models siblings sharing an agent without sharing its conversation lock.
func causalityContext(t *testing.T, root, leaf string) context.Context {
	t.Helper()
	ctx := siwcQueueTraceContext(t.Context(), NewUpstreamSessionUUID())
	return context.WithValue(ctx, siwcBindingKey{}, &siwcRequestBinding{
		owner: "causality-owner", session: root, transportSession: leaf, transportScopeKind: "thread",
	})
}

func causalityCounts(e *siwcExecutor, a *auth.Account) (gates, users, inflight, agentWaiters int) {
	e.mu.Lock()
	gates = len(e.admissions)
	for _, gate := range e.admissions {
		users += gate.users
	}
	e.mu.Unlock()
	rows, agentWaiters := a.SIWCAgentSnapshots()
	for _, row := range rows {
		inflight += row.Inflight
	}
	return
}

func causalityAssertEmpty(t *testing.T, e *siwcExecutor, a *auth.Account) {
	t.Helper()
	require.Eventually(t, func() bool {
		gates, users, inflight, waiting := causalityCounts(e, a)
		return gates == 0 && users == 0 && inflight == 0 && waiting == 0 && e.performanceSnapshot().ActiveLeases == 0
	}, time.Second, time.Millisecond)
}

func causalityDrain(t *testing.T, response *http.Response, err error) {
	t.Helper()
	require.NoError(t, err)
	require.NotNil(t, response)
	defer response.Body.Close()
	require.Equal(t, 200, response.StatusCode)
	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
}

func TestSIWCCausality503DoesNotLeave409Lock(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, mock, _ := siwcMultiRuntime(t)
	e.store.SetSchedulerEngine("indexed")
	limit := int64(1)
	require.True(t, e.store.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &limit, nil))
	ctx := causalityContext(t, "root", "leaf")
	busy, err := e.store.AcquireSIWCAgent(t.Context(), a, "causality-owner", "root", "", "gpt-6-astra")
	require.NoError(t, err)
	defer busy.Close()
	body := []byte(siwcTestBody("", "full history"))
	for i := 0; i < 14; i++ {
		resp, err := e.execute(ctx, a, body, "", "causality-owner", "root")
		require.Nil(t, resp)
		var failure *Error
		require.ErrorAs(t, err, &failure)
		require.Equal(t, 503, failure.HTTPStatus)
		require.Equal(t, "session_capacity_busy", failure.Code)
		gates, users, inflight, waiting := causalityCounts(e, a)
		require.Zero(t, gates, "503 must release the conversation admission")
		require.Zero(t, users)
		require.Equal(t, 1, inflight, "only the pre-existing holder remains")
		require.Zero(t, waiting)
	}
	require.Empty(t, mock.snapshot(), "capacity errors must not reach upstream")
	busy.Close()
	resp, err := e.execute(ctx, a, body, "", "causality-owner", "root")
	causalityDrain(t, resp, err)
	causalityAssertEmpty(t, e, a)
	t.Log("14 capacity 503s -> 0 leaked gates/slots; after holder release, same conversation succeeds")
}

func TestSIWCCausality409And503ShareHolderButDoNotLeak(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, _, _ := siwcMultiRuntime(t)
	e.store.SetSchedulerEngine("indexed")
	limit := int64(1)
	require.True(t, e.store.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &limit, nil))
	body := []byte(siwcTestBody("", "full history"))
	holderCtx, cancel := context.WithCancel(causalityContext(t, "root", "same-thread"))
	defer cancel()
	holder, err := e.execute(holderCtx, a, body, "", "causality-owner", "root")
	require.NoError(t, err)
	defer holder.Body.Close()
	// Deliberately do not consume the stream: the producer retains its lease
	// while writing downstream. No real upstream or credentials are involved.
	const count = 12
	errors := make(chan error, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := e.execute(causalityContext(t, "root", "same-thread"), a, body, "", "causality-owner", "root")
			if resp != nil {
				resp.Body.Close()
			}
			errors <- err
		}()
	}
	require.Eventually(t, func() bool {
		_, users, _, _ := causalityCounts(e, a)
		return users == count+1
	}, 800*time.Millisecond, time.Millisecond)
	_, _, active, waiting := causalityCounts(e, a)
	require.Equal(t, 1, active, "12 same-thread waiters must not consume child slots")
	require.Zero(t, waiting)
	// A different leaf does not wait for the conversation lock, but it still
	// shares the full root-bound agent and therefore receives the exact 503.
	resp, err := e.execute(causalityContext(t, "root", "sibling-thread"), a, body, "", "causality-owner", "root")
	require.Nil(t, resp)
	var failure *Error
	require.ErrorAs(t, err, &failure)
	require.Equal(t, "session_capacity_busy", failure.Code)
	require.Equal(t, 503, failure.HTTPStatus)
	// Another root can use the other agent on the same account.
	resp, err = e.execute(causalityContext(t, "other-root", "other-thread"), a, body, "", "causality-owner", "other-root")
	causalityDrain(t, resp, err)
	wg.Wait()
	close(errors)
	for err := range errors {
		require.True(t, isSIWCSessionBusy(err), "%v", err)
	}
	gates, users, active, waiting := causalityCounts(e, a)
	require.Equal(t, 1, gates)
	require.Equal(t, 1, users)
	require.Equal(t, 1, active)
	require.Zero(t, waiting)
	// Test both explicit body-close and cancellation cleanup together.
	cancel()
	holder.Body.Close()
	causalityAssertEmpty(t, e, a)
	for _, leaf := range []string{"same-thread", "sibling-thread"} {
		resp, err = e.execute(causalityContext(t, "root", leaf), a, body, "", "causality-owner", "root")
		causalityDrain(t, resp, err)
	}
	causalityAssertEmpty(t, e, a)
	t.Log("1 blocked holder -> 12 conversation 409s + sibling capacity 503; other root succeeds; cancel/close holder -> both recover")
}

func TestSIWCCausality409WithFreeCapacityDoesNotCause503(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, _, _ := siwcMultiRuntime(t)
	e.store.SetSchedulerEngine("indexed")
	limit := int64(4)
	require.True(t, e.store.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &limit, nil))
	body := []byte(siwcTestBody("", "full history"))
	holder, err := e.execute(causalityContext(t, "root", "same"), a, body, "", "causality-owner", "root")
	require.NoError(t, err)
	defer holder.Body.Close()
	resp, err := e.execute(causalityContext(t, "root", "same"), a, body, "", "causality-owner", "root")
	require.Nil(t, resp)
	require.True(t, isSIWCSessionBusy(err))
	_, _, active, _ := causalityCounts(e, a)
	require.Equal(t, 1, active)
	resp, err = e.execute(causalityContext(t, "root", "sibling"), a, body, "", "causality-owner", "root")
	causalityDrain(t, resp, err)
	holder.Body.Close()
	causalityAssertEmpty(t, e, a)
	t.Log("409 reproduced while agent has free slots; sibling request succeeds, no 503")
}

func TestSIWCCausalityConversationWaitRetainsOuterAccountReservation(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, _, _ := siwcMultiRuntime(t)
	e.store.SetSchedulerEngine("indexed")
	limit := int64(4)
	require.True(t, e.store.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &limit, nil))
	ctx, cancel := context.WithCancel(causalityContext(t, "root", "same"))
	defer cancel()
	policy := auth.DispatchPolicyStandard.WithModel("gpt-6-astra").WithSIWCIdentity(ctx, "causality-owner", "root", "")
	first := e.store.NextExcludingWithDispatch(101, nil, nil, policy)
	require.Same(t, a, first)
	defer e.store.Release(first)
	body := []byte(siwcTestBody("", "full history"))
	holder, err := e.execute(ctx, a, body, "", "causality-owner", "root")
	require.NoError(t, err)
	defer holder.Body.Close()
	var wg sync.WaitGroup
	var rejection auth.SelectionDiagnostic
	admitted := 0
	for i := 0; i < 32; i++ {
		trace := &auth.SelectionTrace{}
		selected := e.store.TakePreferredAccountWithDispatch(a.ID(), 101, nil, nil, policy, trace)
		if selected == nil {
			rejection = trace.Snapshot()
			break
		}
		admitted++
		wg.Add(1)
		go func(selected *auth.Account) {
			defer wg.Done()
			defer e.store.Release(selected)
			resp, _ := e.execute(ctx, selected, body, "", "causality-owner", "root")
			if resp != nil {
				resp.Body.Close()
			}
		}(selected)
	}
	require.NotEmpty(t, rejection.Reasons, "bounded parent capacity should eventually reject a burst")
	require.Eventually(t, func() bool {
		_, users, _, _ := causalityCounts(e, a)
		return users == admitted+1
	}, 800*time.Millisecond, time.Millisecond)
	_, users, inflight, _ := causalityCounts(e, a)
	require.Equal(t, 1, inflight)
	t.Logf("outer reservations=%d, conversation users=%d, child inflight=%d, rejection=%v", a.GetActiveRequests(), users, inflight, rejection.Reasons)
	require.NotContains(t, rejection.Reasons, "siwc_agent_concurrency_exhausted", "outer reservation pressure is distinct from the supplied log's child-capacity rejection")
	cancel()
	holder.Body.Close()
	wg.Wait()
	causalityAssertEmpty(t, e, a)
	require.EqualValues(t, 1, a.GetActiveRequests(), "only the test's still-reserved holder remains")
}
