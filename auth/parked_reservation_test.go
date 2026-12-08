package auth

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestParkedReservationResumeIsSingleUseAndRevalidates(t *testing.T) {
	for _, scenario := range []string{"resume", "disabled", "excluded", "filter", "full"} {
		t.Run(scenario, func(t *testing.T) {
			s, a := agentStoreFixture(t, 1)
			policy := DispatchPolicyStandard.WithModel("model")
			selected := s.TakePreferredAccountWithDispatch(a.ID(), 0, nil, nil, policy)
			require.Same(t, a, selected)
			count := a.GetTotalRequests()
			parked := s.ParkReservation(selected)
			require.Zero(t, a.GetActiveRequests())
			var exclude map[int64]bool
			var filter AccountFilter
			heldCount := 0
			switch scenario {
			case "disabled":
				s.ApplyAccountEnabled(a.ID(), false)
			case "excluded":
				exclude = map[int64]bool{a.ID(): true}
			case "filter":
				filter = func(*Account) bool { return false }
			case "full":
				reserved := make([]*Account, 0, 9)
				for i := 0; i < 9; i++ {
					held := s.TakePreferredAccountWithDispatch(a.ID(), 0, nil, nil, policy)
					require.Same(t, a, held)
					reserved = append(reserved, held)
				}
				heldCount = len(reserved)
				defer func() {
					for _, held := range reserved {
						s.Release(held)
					}
				}()
			}
			resumed := parked.Resume(0, exclude, filter, policy)
			if scenario == "resume" {
				require.Same(t, a, resumed)
				require.Equal(t, count, a.GetTotalRequests())
				s.Release(resumed)
			} else {
				require.Nil(t, resumed)
			}
			require.Nil(t, parked.Resume(0, nil, nil, policy), "cannot reuse a resume token")
			require.EqualValues(t, heldCount, a.GetActiveRequests())
		})
	}
}

func TestParkedReservationWaitsForSameAccountCapacity(t *testing.T) {
	for _, cancelFirst := range []bool{false, true} {
		s, a := agentStoreFixture(t, 1)
		policy := DispatchPolicyStandard.WithModel("model")
		current := s.TakePreferredAccountWithDispatch(a.ID(), 0, nil, nil, policy)
		require.Same(t, a, current)
		parked := s.ParkReservation(current)
		reserved := make([]*Account, 0, 9)
		for i := 0; i < 9; i++ {
			held := s.TakePreferredAccountWithDispatch(a.ID(), 0, nil, nil, policy)
			require.Same(t, a, held)
			reserved = append(reserved, held)
		}
		releaseAll := func() {
			for _, held := range reserved {
				s.Release(held)
			}
			reserved = nil
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		done := make(chan *Account, 1)
		go func() { done <- parked.ResumeWhenAvailable(ctx, 0, nil, nil, policy) }()
		require.Eventually(t, func() bool { return s.schedulerAvailabilityHub().waiters.Load() > 0 }, time.Second, time.Millisecond)
		if cancelFirst {
			cancel()
			require.Nil(t, <-done)
			releaseAll()
		} else {
			releaseAll()
			resumed := <-done
			require.Same(t, a, resumed)
			s.Release(resumed)
			cancel()
		}
		require.Zero(t, a.GetActiveRequests())
		require.Zero(t, s.schedulerAvailabilityHub().waiters.Load())
		require.Nil(t, parked.Resume(0, nil, nil, policy))
	}
}
