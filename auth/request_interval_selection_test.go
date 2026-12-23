package auth

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRequestIntervalFreshSelectionAndStickyBypass(t *testing.T) {
	intervalTestSettings(t, true, 60000)
	for _, engine := range []string{"legacy", "indexed", "shadow"} {
		for _, lazy := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/lazy=%v", engine, lazy), func(t *testing.T) {
				s := &Store{accounts: []*Account{{DBID: 1, AccessToken: "one"}, {DBID: 2, AccessToken: "two"}}, maxConcurrency: 100}
				s.SetSchedulerEngine(engine)
				s.SetLazyMode(lazy)
				first, _ := s.NextForSession("first", 0, nil)
				require.NotNil(t, first)
				s.BindSessionAffinity("first", first, "")
				s.Release(first)
				second, _ := s.NextForSession("second", 0, nil)
				require.NotNil(t, second)
				require.NotEqual(t, first.ID(), second.ID(), "fresh request must select another ready account")
				s.Release(second)
				for i := 0; i < 10; i++ {
					sticky, _ := s.NextForSession("first", 0, nil)
					require.Same(t, first, sticky, "existing affinity bypasses only the fresh-admission interval")
					s.Release(sticky)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
				defer cancel()
				start := time.Now()
				sticky, _ := s.WaitForSessionAvailable(ctx, "first", 10*time.Second, 0, nil)
				require.Same(t, first, sticky, "the waiting selector must resolve sticky affinity before fresh interval checks")
				s.Release(sticky)
				blocked, _ := s.WaitForSessionAvailable(ctx, "new", 10*time.Second, 0, nil)
				require.Nil(t, blocked)
				require.NoError(t, ctx.Err(), "exhausted interval candidates must not wait")
				require.Less(t, time.Since(start), 250*time.Millisecond)
				for _, a := range s.accounts {
					require.Zero(t, a.GetActiveRequests())
				}
				trace := &SelectionTrace{}
				require.Nil(t, s.NextExcludingWithDispatch(0, nil, nil, DispatchPolicyStandard, trace))
				require.Contains(t, trace.Snapshot().Reasons, "request_interval_exhausted")
				require.NotContains(t, trace.Snapshot().Reasons, "siwc_agent_concurrency_exhausted")
			})
		}
	}
}

func TestRequestIntervalParallelFreshAdmissionIsAtomic(t *testing.T) {
	intervalTestSettings(t, true, 60000)
	s := &Store{maxConcurrency: 100}
	for i := int64(1); i <= 16; i++ {
		s.accounts = append(s.accounts, &Account{DBID: i, AccessToken: "test"})
	}
	s.SetSchedulerEngine("indexed")
	var wg sync.WaitGroup
	var mu sync.Mutex
	counts := map[int64]int{}
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a := s.Next(); a != nil {
				mu.Lock()
				counts[a.ID()]++
				mu.Unlock()
				s.Release(a)
			}
		}()
	}
	wg.Wait()
	require.Len(t, counts, 16)
	for id, count := range counts {
		require.Equal(t, 1, count, "account %d", id)
	}
}

func TestRequestIntervalSIWCChildrenAndBoundIdentity(t *testing.T) {
	intervalTestSettings(t, true, 60000)
	s, a := agentStoreFixture(t, 100, 100, 100)
	s.SetSchedulerEngine("indexed")
	ids := map[string]bool{}
	for i := 0; i < 3; i++ {
		session := fmt.Sprint(i)
		p := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(t.Context(), "owner", session, "")
		picked := s.NextExcludingWithDispatch(0, nil, nil, p)
		require.Same(t, a, picked, "parent must not carry the child admission clock")
		l, err := s.AcquireSIWCAgent(t.Context(), a, "owner", session, "", "model")
		require.NoError(t, err)
		require.False(t, ids[l.RegistrationID])
		ids[l.RegistrationID] = true
		l.Close()
		s.Release(picked)
	}
	p := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(t.Context(), "owner", "0", "")
	picked := s.NextExcludingWithDispatch(0, nil, nil, p)
	require.Same(t, a, picked)
	l, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "0", "", "model")
	require.NoError(t, err)
	require.Equal(t, "sticky_session", l.Reason)
	l.Close()
	s.Release(picked)
	p = DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(t.Context(), "owner", "new", "")
	require.Nil(t, s.NextExcludingWithDispatch(0, nil, nil, p))
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	l, err = s.AcquireSIWCAgent(ctx, a, "owner", "new", "", "model")
	require.Error(t, err)
	require.Nil(t, l)
	require.NoError(t, ctx.Err(), "admission race must also fail without queuing")
	_, waiting := a.SIWCAgentSnapshots()
	require.Zero(t, waiting)
}
