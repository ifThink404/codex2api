package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

// The same outer 409 can hide two different holders: one waiting for a full
// sticky agent, or one already executing with spare capacity. Record evidence
// from the real admission + agent acquisition chain, not fabricated log objects.
func TestSIWC409EvidenceDistinguishesAgentWaitFromExecution(t *testing.T) {
	smallSIWCTransportSettings(t)
	for _, agentFull := range []bool{true, false} {
		t.Run(fmt.Sprint("agent_full_", agentFull), func(t *testing.T) {
			e, a, _, db := siwcMultiRuntime(t)
			e.store.SetSchedulerEngine("legacy")
			h := NewHandler(e.store, db, nil, nil)
			h.siwcOnce.Do(func() { h.siwcRuntime = e })
			limit := int64(4)
			if agentFull {
				limit = 1
			}
			require.True(t, e.store.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &limit, nil))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			body := []byte(siwcTestBody("", "queue evidence"))
			first := siwcCacheOnlyContext(h, ctx, body, "Session-Id")
			binding := first.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
			binding.queueIdentity.IdempotencyHash = "same-idempotent-operation"
			var occupied *auth.SIWCAgentLease
			var sibling *auth.SIWCAgentLease
			if agentFull {
				var err error
				occupied, err = e.store.AcquireSIWCAgent(ctx, a, binding.owner, binding.session, "", "gpt-6-astra")
				require.NoError(t, err)
				defer occupied.Close()
				sibling, err = e.store.AcquireSIWCAgent(auth.WithSIWCCapacitySpillover(ctx), a, binding.owner, binding.session, "", "gpt-6-astra")
				require.NoError(t, err)
				defer sibling.Close()
			}
			type outcome struct {
				response *http.Response
				err      error
			}
			result := make(chan outcome, 1)
			go func() { r, err := ExecuteSIWCRequest(first.Request.Context(), a, body, ""); result <- outcome{r, err} }()
			require.Eventually(t, func() bool {
				e.mu.Lock()
				defer e.mu.Unlock()
				for _, gate := range e.admissions {
					audit := gate.audit.Load()
					if audit == nil {
						continue
					}
					phase, _ := audit.phase.Load().(string)
					if agentFull {
						return phase == "agent_admission" && a.SIWCQueueCapacitySnapshot(ctx, binding.owner, binding.session, "", "gpt-6-astra").Waiting > 0
					}
					return audit.agent.Load() != nil && phase == "downstream_write"
				}
				return false
			}, 2*time.Second, time.Millisecond)
			waiter := siwcCacheOnlyContext(h, ctx, body, "Session-Id")
			waiter.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding).queueIdentity.IdempotencyHash = "same-idempotent-operation"
			_, err := ExecuteSIWCRequest(waiter.Request.Context(), a, body, "")
			require.True(t, isSIWCSessionBusy(err), fmt.Sprint(err))
			q := snapshotUpstreamTrace(waiter.Request.Context()).Transport.SIWC.ConnectionQueue
			require.Equal(t, 2, q.EvidenceVersion)
			require.Equal(t, "legacy", q.SchedulerEngine)
			require.Equal(t, "headers.Session-Id/Session_id", q.Request.IdentityCarrier)
			require.NotNil(t, q.Progress)
			require.Zero(t, q.Progress.GrantsDuringWait)
			capacity := q.AgentCapacityAtResult
			require.NotNil(t, capacity)
			require.NotNil(t, capacity.BoundAgent)
			require.Equal(t, 1, capacity.BoundAgent.Inflight)
			require.EqualValues(t, limit, capacity.BoundAgent.Limit)
			if agentFull {
				require.Zero(t, capacity.AvailableAgents, "spillover waits only when both registrations are full")
				require.Equal(t, "busy", capacity.BoundAgent.Status)
				require.Equal(t, "agent_admission", q.Holder.Phase)
				require.Nil(t, q.Holder.Agent, "holder has not acquired an agent yet")
				require.Positive(t, capacity.Waiting)
				occupied.Close()
				sibling.Close()
			} else {
				require.Positive(t, capacity.AvailableAgents)
				require.Equal(t, "ready", capacity.BoundAgent.Status)
				require.Equal(t, "downstream_write", q.Holder.Phase)
				require.Equal(t, capacity.BoundAgent.RegistrationID, q.Holder.Agent.RegistrationID)
			}
			select {
			case outcome := <-result:
				require.NoError(t, outcome.err)
				defer outcome.response.Body.Close()
				_, err := io.Copy(io.Discard, outcome.response.Body)
				require.NoError(t, err)
			case <-time.After(2 * time.Second):
				t.Fatal("holder did not recover after capacity was released")
			}
			t.Logf("holder_phase=%s bound_agent=%s occupancy=%d/%d available_agents=%d agent_waiters=%d", q.Holder.Phase, capacity.BoundAgent.RegistrationID, capacity.BoundAgent.Inflight, capacity.BoundAgent.Limit, capacity.AvailableAgents, capacity.Waiting)
		})
	}
}

func TestSIWC409EvidenceShowsProgressWhileHolderChanges(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, _, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	body := []byte(siwcTestBody("", "serial workload"))
	first := siwcCacheOnlyContext(h, ctx, body, "Session-Id")
	b := first.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
	b.queueIdentity.IdempotencyHash = "same-idempotent-operation"
	_, release, err := e.acquireAdmission(first.Request.Context(), a, b.owner, b.session, body)
	require.NoError(t, err)
	defer release()
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	results := make(chan *siwcConnectionQueueDiagnostic, 20)
	for i := 0; i < 20; i++ {
		c := siwcCacheOnlyContext(h, ctx, body, "Session-Id")
		c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding).queueIdentity.IdempotencyHash = "same-idempotent-operation"
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, done, err := e.acquireAdmission(c.Request.Context(), a, b.owner, b.session, body)
			defer done()
			if isSIWCSessionBusy(err) {
				results <- snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC.ConnectionQueue
				return
			}
			if err == nil {
				select {
				case <-time.After(100 * time.Millisecond):
				case <-ctx.Done():
				}
			}
		}()
	}
	require.Eventually(t, func() bool { _, users, _, _ := causalityCounts(e, a); return users == 21 }, time.Second, time.Millisecond)
	release()
	select {
	case q := <-results:
		require.Positive(t, q.Progress.GrantsDuringWait)
		require.NotEqual(t, q.InitialHolder.RequestID, q.Holder.RequestID)
		require.Equal(t, 2, q.EvidenceVersion)
		t.Logf("409 despite progress: grants_during_wait=%d users_at_entry=%d later_arrival_admitted=%v", q.Progress.GrantsDuringWait, q.Progress.UsersAtEntry, q.Progress.LaterArrivalAdmitted)
	case <-time.After(2 * time.Second):
		t.Fatal("expected an overloaded, advancing serial queue to time out")
	}
}
