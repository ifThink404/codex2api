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

func TestFastSchedulerSlowFilterDoesNotHoldGlobalLock(t *testing.T) {
	for _, shadow := range []bool{false, true} {
		t.Run(map[bool]string{false: "acquire", true: "shadow"}[shadow], func(t *testing.T) {
			scheduler := NewFastScheduler(10, "round_robin")
			scheduler.Rebuild([]*Account{newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 10)})
			entered, unblock, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var once sync.Once
			filter := func(*Account) bool { once.Do(func() { close(entered) }); <-unblock; return true }
			go func() {
				defer close(finished)
				if shadow {
					scheduler.HasAvailableWithDispatch(0, nil, filter, DispatchPolicyStandard)
				} else {
					scheduler.Release(scheduler.AcquireExcludingWithFilter(0, nil, filter))
				}
			}()
			<-entered
			acquired := make(chan *Account, 1)
			go func() { acquired <- scheduler.Acquire() }()
			blocked := false
			var account *Account
			select {
			case account = <-acquired:
			case <-time.After(200 * time.Millisecond):
				blocked = true
			}
			close(unblock)
			if blocked {
				account = <-acquired
			}
			<-finished
			scheduler.Release(account)
			require.NotNil(t, account)
			require.False(t, blocked, "an external cooldown lookup must not stall unrelated scheduler acquisitions")
		})
	}
}

func TestIndexedFreshSelectionDoesNotHoldAdmissionLockDuringFilter(t *testing.T) {
	for _, mode := range []string{database.SessionBalanceSession, database.SessionBalanceWindow} {
		t.Run(mode, func(t *testing.T) {
			account := newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 10)
			store := newSessionWindowBalanceStore(t, account)
			t.Cleanup(store.Stop)
			store.SetSchedulerEngine("indexed")
			store.SetSessionBalanceMode(mode)
			entered, unblock, done := make(chan struct{}), make(chan struct{}), make(chan *Account, 1)
			var once sync.Once
			go func() {
				picked, _ := store.NextForSessionWithFilter("slow-session", 0, nil, func(*Account) bool {
					once.Do(func() { close(entered) })
					<-unblock
					return true
				})
				done <- picked
			}()
			<-entered
			fast := make(chan *Account, 1)
			go func() { picked, _ := store.NextForSession("other-session", 0, nil); fast <- picked }()
			blocked := false
			var picked *Account
			select {
			case picked = <-fast:
			case <-time.After(200 * time.Millisecond):
				blocked = true
			}
			close(unblock)
			if blocked {
				picked = <-fast
			}
			slow := <-done
			store.Release(picked)
			store.Release(slow)
			require.NotNil(t, picked)
			require.NotNil(t, slow)
			require.False(t, blocked)
		})
	}
}

func TestFastSchedulerRevalidatesMembershipAfterFilter(t *testing.T) {
	for _, shadow := range []bool{false, true} {
		scheduler := NewFastScheduler(2, "round_robin")
		old := newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 2)
		replacement := newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 2)
		scheduler.Rebuild([]*Account{old})
		filter := func(account *Account) bool {
			if account == old {
				scheduler.Remove(1) // Would deadlock if called under either scheduler lock.
				scheduler.Update(replacement)
			}
			return account == old
		}
		if shadow {
			require.False(t, scheduler.HasAvailableWithDispatch(0, nil, filter, DispatchPolicyStandard))
		} else {
			require.Nil(t, scheduler.AcquireExcludingWithFilter(0, nil, filter), "the replacement needs its own filter decision")
		}
		require.Zero(t, old.GetActiveRequests())
		require.Zero(t, replacement.GetActiveRequests())
	}
}

func TestFastSchedulerFilteredBurstUsesLiveCapacityRatios(t *testing.T) {
	scheduler := NewFastScheduler(100, "round_robin")
	a := newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 10)
	b := newFastSchedulerTestAccount(2, HealthTierHealthy, 100, 30)
	scheduler.Rebuild([]*Account{a, b})
	const requests = 40
	gate := make(chan struct{})
	var entered atomic.Int64
	ready := make(chan struct{})
	results := make(chan *Account, requests)
	for range requests {
		go func() {
			var first bool
			filter := func(*Account) bool {
				if !first {
					first = true
					if entered.Add(1) == requests {
						close(ready)
					}
					<-gate
				}
				return true
			}
			results <- scheduler.acquireExcludingWithDispatch(0, nil, filter, DispatchPolicyStandard, nil, &freshSessionBalance{mode: database.SessionBalanceWindow})
		}()
	}
	<-ready // Every request has reached external filtering with no reservation.
	close(gate)
	counts := map[int64]int{}
	var accounts []*Account
	for range requests {
		account := <-results
		if account != nil {
			counts[account.ID()]++
			accounts = append(accounts, account)
		}
	}
	for _, account := range accounts {
		scheduler.Release(account)
	}
	require.Equal(t, map[int64]int{1: 10, 2: 30}, counts)
}

func BenchmarkFastSchedulerFilteredSelection(b *testing.B) {
	for _, balanced := range []bool{false, true} {
		b.Run(fmt.Sprint("balanced=", balanced), func(b *testing.B) {
			scheduler := NewFastScheduler(30, "round_robin")
			accounts := make([]*Account, 130)
			for i := range accounts {
				accounts[i] = newFastSchedulerTestAccount(int64(i+1), HealthTierHealthy, 100, 30)
			}
			scheduler.Rebuild(accounts)
			var balance *freshSessionBalance
			if balanced {
				balance = &freshSessionBalance{mode: database.SessionBalanceWindow}
			}
			filter := func(*Account) bool { return true }
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				scheduler.Release(scheduler.acquireExcludingWithDispatch(0, nil, filter, DispatchPolicyStandard, nil, balance))
			}
		})
	}
}
