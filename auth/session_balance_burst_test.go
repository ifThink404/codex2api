package auth

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSessionBalanceUsesCapacityRatios(t *testing.T) {
	for _, engine := range []string{"legacy", "shadow", "indexed"} {
		for _, mode := range []string{database.SessionBalanceSession, database.SessionBalanceWindow} {
			t.Run(engine+"/"+mode, func(t *testing.T) {
				a := newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 10)
				b := newFastSchedulerTestAccount(2, HealthTierHealthy, 100, 30)
				smallLimit, largeLimit := int64(10), int64(30)
				a.BaseConcurrencyOverride, b.BaseConcurrencyOverride = &smallLimit, &largeLimit
				s := newSessionWindowBalanceStore(t, a, b)
				t.Cleanup(s.Stop)
				s.SetSchedulerEngine(engine)
				s.SetSessionBalanceMode(mode)
				a.SessionCapacityMax, b.SessionCapacityMax = 10, 30
				if mode == database.SessionBalanceSession {
					for i := range 7 {
						admitWindow(t, s, a, fmt.Sprint("a-", i))
					}
					for i := range 11 {
						admitWindow(t, s, b, fmt.Sprint("b-", i))
					}
				} else {
					atomic.StoreInt64(&a.ActiveRequests, 7)
					atomic.StoreInt64(&a.OccupiedRequests, 7)
					atomic.StoreInt64(&b.ActiveRequests, 11)
					atomic.StoreInt64(&b.OccupiedRequests, 11)
				}
				selected, _ := s.NextForSession("fresh", 0, nil)
				require.NotNil(t, selected)
				defer s.Release(selected)
				require.Equal(t, b.ID(), selected.ID(), "11/30 must beat 7/10 even though its absolute count is higher")
			})
		}
	}
}

func TestSessionBalanceBurstSeesOutstandingSelections(t *testing.T) {
	for _, engine := range []string{"legacy", "shadow", "indexed"} {
		for _, shape := range []string{"unstable", "rootless", "bypass", "deferred_binding", "admitted"} {
			for _, initial := range []int{0, 7} {
				t.Run(fmt.Sprintf("%s/%s/lowest=%d", engine, shape, initial), func(t *testing.T) {
					accounts := []*Account{newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 30), newFastSchedulerTestAccount(2, HealthTierHealthy, 100, 30), newFastSchedulerTestAccount(3, HealthTierHealthy, 100, 30)}
					for _, a := range accounts {
						a.GroupIDs = []int64{9}
					}
					s := newSessionWindowBalanceStore(t, accounts...)
					t.Cleanup(s.Stop)
					s.SetMaxConcurrency(30)
					for keyID := int64(1); keyID <= 3; keyID++ {
						s.SetAPIKeyAllowedGroups(keyID, []int64{9})
					}
					s.SetSchedulerEngine(engine)
					s.SetSessionBalanceMode(database.SessionBalanceSession)
					for index, a := range accounts {
						a.SessionCapacityMax = 30
						count := 11
						if index == 0 {
							count = initial
						}
						if shape == "deferred_binding" {
							a.SessionCapacityEnabled = false
						}
						for i := range count {
							key := fmt.Sprintf("existing-%d-%d", index, i)
							if shape == "deferred_binding" {
								s.BindSessionAffinity(key, a, "")
							} else {
								admitWindow(t, s, a, key)
							}
						}
					}
					// No caller binds or releases until every concurrent selection
					// finishes; this reproduces the selection-to-bind burst window.
					const requests = 48
					start := make(chan struct{})
					results := make(chan *Account, requests)
					var wg sync.WaitGroup
					for i := range requests {
						wg.Go(func() {
							<-start
							key := fmt.Sprint("new-", i)
							switch shape {
							case "unstable":
								key = UnstableSessionCapacityPrefix + key
							case "rootless":
								key = ""
							case "bypass":
								key = SessionAccountingBypassAffinityKey(key)
							}
							a, _ := s.NextForSession(key, int64(i%3+1), nil)
							results <- a
						})
					}
					close(start)
					wg.Wait()
					close(results)
					counts := map[int64]int{}
					for a := range results {
						require.NotNil(t, a)
						counts[a.ID()]++
						s.Release(a)
					}
					loads := []int{counts[1], counts[2], counts[3]}
					if shape == "admitted" || shape == "deferred_binding" {
						loads[0] += initial
						loads[1] += 11
						loads[2] += 11
					}
					minimum, maximum := loads[0], loads[0]
					for _, load := range loads {
						minimum = min(minimum, load)
						maximum = max(maximum, load)
					}
					t.Logf("assignments=%v effective_loads=%v", counts, loads)
					require.LessOrEqual(t, maximum-minimum, 1, "burst assignments=%v effective loads=%v", counts, loads)
					for _, a := range accounts {
						require.Zero(t, a.GetActiveRequests())
						require.Zero(t, accountOccupiedRequests(a))
					}
				})
			}
		}
	}
}

func TestSessionBalanceRepeatedBurstsFollowLivePressure(t *testing.T) {
	for _, engine := range []string{"legacy", "shadow", "indexed"} {
		t.Run(engine, func(t *testing.T) {
			accounts := []*Account{newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 30), newFastSchedulerTestAccount(2, HealthTierHealthy, 100, 30), newFastSchedulerTestAccount(3, HealthTierHealthy, 100, 30)}
			s := newSessionWindowBalanceStore(t, accounts...)
			t.Cleanup(s.Stop)
			s.SetMaxConcurrency(30)
			s.SetSchedulerEngine(engine)
			s.SetSessionBalanceMode(database.SessionBalanceSession)
			for i, a := range accounts {
				for j := range i + 1 {
					admitWindow(t, s, a, fmt.Sprintf("old-%d-%d", i, j))
				}
			}
			for wave := range 9 {
				seeds := []int64{3, 11, 17}
				for i, a := range accounts {
					n := seeds[(wave+i)%len(seeds)]
					atomic.StoreInt64(&a.ActiveRequests, n)
					atomic.StoreInt64(&a.OccupiedRequests, n)
				}
				start := make(chan struct{})
				results := make(chan *Account, 48)
				var wg sync.WaitGroup
				for i := range 48 {
					wg.Go(func() {
						<-start
						a, _ := s.NextForSession(UnstableSessionCapacityPrefix+fmt.Sprintf("wave-%d-%d", wave, i), 0, nil)
						results <- a
					})
				}
				close(start)
				wg.Wait()
				close(results)
				var selected []*Account
				for a := range results {
					require.NotNil(t, a)
					selected = append(selected, a)
				}
				minimum, maximum := int64(30), int64(0)
				for _, a := range accounts {
					load := accountOccupiedRequests(a)
					minimum = min(minimum, load)
					maximum = max(maximum, load)
				}
				require.LessOrEqual(t, maximum-minimum, int64(1), "wave %d failed to see outstanding occupancy", wave)
				for _, a := range selected {
					s.Release(a)
				}
				for i, a := range accounts {
					require.Equal(t, seeds[(wave+i)%len(seeds)], accountOccupiedRequests(a))
				}
			}
			for _, a := range accounts {
				atomic.StoreInt64(&a.ActiveRequests, 0)
				atomic.StoreInt64(&a.OccupiedRequests, 0)
			}
		})
	}
}

func TestSessionBalanceLowSessionRatioDoesNotHideBusyExecution(t *testing.T) {
	for _, engine := range []string{"legacy", "shadow", "indexed"} {
		t.Run(engine, func(t *testing.T) {
			a, b := newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 30), newFastSchedulerTestAccount(2, HealthTierHealthy, 100, 30)
			s := newSessionWindowBalanceStore(t, a, b)
			t.Cleanup(s.Stop)
			s.SetMaxConcurrency(30)
			s.SetSchedulerEngine(engine)
			s.SetSessionBalanceMode(database.SessionBalanceSession)
			a.SessionCapacityMax, b.SessionCapacityMax = 100, 30
			for i := range 7 {
				admitWindow(t, s, a, fmt.Sprint("busy-", i))
			}
			for i := range 11 {
				admitWindow(t, s, b, fmt.Sprint("other-", i))
			}
			atomic.StoreInt64(&a.ActiveRequests, 15)
			atomic.StoreInt64(&a.OccupiedRequests, 15)
			selected, _ := s.NextForSession("fresh-counted", 0, nil)
			require.NotNil(t, selected)
			defer s.Release(selected)
			require.Equal(t, b.ID(), selected.ID(), "7/100 sessions must not hide 15/30 occupied execution slots")
		})
	}
}

func TestSessionUtilizationComparisonBoundaries(t *testing.T) {
	const largest = int64(1<<63 - 1)
	for _, tc := range []struct {
		a, ac, b, bc int64
		want         int
	}{
		{7, 10, 11, 30, 1}, {1, 3, 2, 6, 0}, {largest - 1, largest, largest - 2, largest, 1}, {0, 0, 0, 0, 0}, {-1, 30, 0, 30, 0},
	} {
		require.Equal(t, tc.want, compareSessionUtilization(tc.a, tc.ac, tc.b, tc.bc))
	}
}

func BenchmarkSessionBalanceFreshSelection(b *testing.B) {
	for _, size := range []int{100, 1000} {
		for _, shape := range []string{"unstable", "counted"} {
			b.Run(fmt.Sprintf("%s/accounts=%d", shape, size), func(b *testing.B) {
				s := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 30, SessionBalanceMode: database.SessionBalanceSession})
				defer s.Stop()
				for i := range size {
					a := newFastSchedulerTestAccount(int64(i+1), HealthTierHealthy, 100, 30)
					a.SessionCapacityEnabled = true
					a.SessionCapacityMax = 30
					a.SessionCapacityIdleTTLSeconds = 3600
					s.AddAccount(a)
					if !s.AdmitAccountSession(a, fmt.Sprint("existing-", i), time.Now()) {
						b.Fatal("seed admission")
					}
				}
				s.SetSchedulerEngine("indexed")
				key := "probe"
				if shape == "unstable" {
					key = UnstableSessionCapacityPrefix + key
				}
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					a := s.nextAccountForFreshAffinityWithDispatch(key, 0, nil, nil, DispatchPolicyStandard)
					if a == nil {
						b.Fatal("no account selected")
					}
					s.Release(a)
				}
			})
		}
	}
}
