package auth

import (
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/cache"
)

// Compare against the original binding-table scan. Called between operations
// (or after joining writers), so the expected view has an exact time boundary.
func checkBalanceIndex(t *testing.T, s *Store, now time.Time) {
	t.Helper()
	want := make(map[int64]int64)
	live := 0
	for key, b := range s.sessionBindings {
		if !b.expiresAt.After(now) {
			continue
		}
		live++
		if _, related := RelatedSessionRootKey(key); !related && !isProcessLocalSessionAffinityKey(key) && !isSessionAccountingBypassKey(key) {
			want[b.accountID]++
		}
	}
	got := s.accountSessionBalanceSnapshot(s.accounts, now)
	for _, acc := range s.accounts {
		if got[acc.ID()].sessions != want[acc.ID()] {
			t.Fatalf("account %d: got %d, want %d", acc.ID(), got[acc.ID()].sessions, want[acc.ID()])
		}
	}
	idx := s.affinityIndex
	if idx == nil || len(idx.byAccount) != len(want) || len(idx.expiry) != live || len(s.sessionBindings) != live {
		t.Fatalf("index and bindings disagree, want %d live", live)
	}
	for i, d := range idx.expiry {
		b, ok := s.sessionBindings[d.key]
		if !ok || b.deadline != d || d.slot != i || !d.at.After(now) || d.at.After(b.expiresAt) || (i > 0 && idx.expiry.Less(i, (i-1)/2)) {
			t.Fatalf("bad deadline at slot %d", i)
		}
	}
}

func TestAffinityBalanceIndexMatchesScan(t *testing.T) {
	rng := rand.New(rand.NewSource(4109))
	now := time.Unix(1900000000, 0)
	s := &Store{accounts: []*Account{{DBID: 1}, {DBID: 2}, {DBID: 3}}}
	keys := []string{RelatedSessionAffinityKey("root"), ProtectedRelatedSessionAffinityKey("root"), UnstableSessionCapacityPrefix + "local", SessionAccountingBypassAffinityKey("internal")}
	for i := 0; i < 139; i++ {
		keys = append(keys, fmt.Sprintf("k-%03d", i))
	}
	for i := 0; i < 6000; i++ {
		key := keys[rng.Intn(len(keys))]
		s.sessionMu.Lock()
		if rng.Intn(5) == 0 {
			if b, ok := s.sessionBindings[key]; ok {
				s.removeSessionBindingLocked(key, b)
			}
		} else {
			ttl := time.Duration(rng.Intn(26)-1) * time.Second
			s.setSessionBindingLocked(key, sessionAffinity{accountID: int64(rng.Intn(3) + 1), expiresAt: now.Add(ttl)})
		}
		s.sessionMu.Unlock()
		if i > 100 && i%7 == 0 {
			checkBalanceIndex(t, s, now)
			if rng.Intn(2) == 0 {
				now = now.Add(time.Second)
			}
		}
	}
	checkBalanceIndex(t, s, now.Add(time.Hour))
}

func TestAffinityBalanceIndexTransitions(t *testing.T) {
	a, b := &Account{DBID: 1, AccessToken: "a"}, &Account{DBID: 2, AccessToken: "b"}
	s := &Store{accounts: []*Account{a, b}, maxConcurrency: 8}
	s.BindSessionAffinity("one", a, "")
	checkBalanceIndex(t, s, time.Now())
	for range 100 {
		s.BindSessionAffinity("one", a, "")
	}
	if len(s.affinityIndex.expiry) != 1 {
		t.Fatal("rebinding appended stale deadlines")
	}
	s.PinSessionAffinityAfterTransientFailure("one", a.ID())
	s.ClearSessionAffinityFailurePin("one", a.ID())
	s.BindSessionAffinity("one", b, "")
	s.UnbindSessionAffinity("one", a.ID())
	checkBalanceIndex(t, s, time.Now())
	if !s.ApplyAccountSessionCapacity(b.ID(), true, 3, 120) {
		t.Fatal("enable capacity")
	}
	if n := s.accountSessionBalanceSnapshot(s.accounts, time.Now())[b.ID()].sessions; n != 0 {
		t.Fatalf("hard limit counted soft bindings: %d", n)
	}
	s.BindSessionAffinity("two", b, "")
	if n := s.accountSessionBalanceSnapshot(s.accounts, time.Now())[b.ID()].sessions; n != 1 {
		t.Fatalf("hard count=%d", n)
	}
	if !s.ApplyAccountSessionCapacity(b.ID(), false, 0, 0) {
		t.Fatal("disable capacity")
	}
	checkBalanceIndex(t, s, time.Now())
	if n := s.affinityIndex.byAccount[b.ID()]; n != 2 {
		t.Fatalf("restored soft count=%d", n)
	}
	s.sessionMu.Lock()
	s.setSessionBindingLocked("two", sessionAffinity{accountID: b.ID(), expiresAt: time.Now().Add(time.Hour), proxyURL: "http://local.invalid"})
	s.sessionMu.Unlock()
	s.RemoveProxyURLs([]string{"http://local.invalid"})
	checkBalanceIndex(t, s, time.Now())
	s.UnbindSessionAffinity("one", b.ID())
	checkBalanceIndex(t, s, time.Now())
}

func TestAffinityBalanceIndexMigrationAndCacheRestore(t *testing.T) {
	a := &Account{DBID: 5, AccessToken: "test", UpstreamType: UpstreamOpenAIResponses, BaseURL: "http://local.invalid", APIKey: "test"}
	s := &Store{accounts: []*Account{a}, maxConcurrency: 5}
	s.BindSessionAffinity("legacy", a, "")
	checkBalanceIndex(t, s, time.Now())
	if id, ok := s.RestoreLegacyAPISession("legacy", "root", a); !ok || id != a.ID() {
		t.Fatal("failed to migrate legacy binding")
	}
	checkBalanceIndex(t, s, time.Now())
	s.UnbindSessionAffinity("legacy", a.ID())
	checkBalanceIndex(t, s, time.Now())
	requireSessionBinding(t, s, "root", a.ID())
	mem := cache.NewMemory(1)
	defer mem.Close()
	s.tokenCache = mem
	if err := mem.SetSessionAffinity(t.Context(), "from-cache", cache.SessionAffinityBinding{AccountID: a.ID()}, time.Hour); err != nil {
		t.Fatal(err)
	}
	got, _ := s.NextForSession("from-cache", 0, nil)
	if got != a {
		t.Fatal("cached owner not selected")
	}
	s.Release(got)
	requireSessionBinding(t, s, "from-cache", a.ID())
	checkBalanceIndex(t, s, time.Now())
}

func TestAffinityBalanceIndexConcurrent(t *testing.T) {
	a, b := &Account{DBID: 1, AccessToken: "a"}, &Account{DBID: 2, AccessToken: "b"}
	s := &Store{accounts: []*Account{a, b}, maxConcurrency: 8}
	s.accountSessionBalanceSnapshot(s.accounts, time.Now())
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Go(func() {
			for j := 0; j < 400; j++ {
				key := fmt.Sprintf("root-%d", (i+j)%61)
				acc := s.accounts[(i+j)%2]
				switch (i + j) % 5 {
				case 0:
					s.UnbindSessionAffinity(key, acc.ID())
				case 1:
					s.accountSessionBalanceSnapshot(s.accounts, time.Now())
				case 2:
					s.PinSessionAffinityAfterTransientFailure(key, acc.ID())
				default:
					s.BindSessionAffinity(key, acc, "")
				}
			}
		})
	}
	wg.Wait()
	checkBalanceIndex(t, s, time.Now())
}

func TestAffinityBalanceBatchExpiry(t *testing.T) {
	now := time.Unix(1900000000, 0)
	s := &Store{accounts: []*Account{{DBID: 1}, {DBID: 2}}}
	checkBalanceIndex(t, s, now)
	s.sessionMu.Lock()
	for i := 0; i < 8192; i++ {
		key := fmt.Sprintf("entry-%d", i)
		if i%13 == 2 {
			key = RelatedSessionAffinityKey(key)
		}
		if i == 1 {
			key = "   "
		}
		s.setSessionBindingLocked(key, sessionAffinity{accountID: int64(1 + i%2), expiresAt: now.Add(time.Duration(1+i%4) * time.Second)})
	}
	s.sessionMu.Unlock()
	for i := 0; i <= 4; i++ {
		checkBalanceIndex(t, s, now.Add(time.Duration(i)*time.Second))
	}
}

func TestAffinityBalanceBulkRenewalsAndShorterTTL(t *testing.T) {
	now := time.Unix(1900000000, 0)
	s := &Store{accounts: []*Account{{DBID: 1}, {DBID: 2}}}
	checkBalanceIndex(t, s, now)
	s.sessionMu.Lock()
	for i := 0; i < 2048; i++ {
		key := fmt.Sprint("renew", i)
		s.setSessionBindingLocked(key, sessionAffinity{accountID: 1, expiresAt: now.Add(time.Minute)})
		if i%2 == 0 {
			s.setSessionBindingLocked(key, sessionAffinity{accountID: 2, expiresAt: now.Add(time.Hour)})
		}
	}
	s.sessionMu.Unlock()
	checkBalanceIndex(t, s, now.Add(time.Minute))
	if s.affinityIndex.byAccount[2] != 1024 || s.affinityIndex.byAccount[1] != 0 {
		t.Fatal("expired renewed keys")
	}
	s.sessionMu.Lock()
	s.setSessionBindingLocked("renew0", sessionAffinity{accountID: 1, expiresAt: now.Add(time.Minute * 2)})
	s.sessionMu.Unlock()
	checkBalanceIndex(t, s, now.Add(time.Minute*2))
	checkBalanceIndex(t, s, now.Add(time.Hour))
}
