package auth

import (
	"sync"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCCapacitySpilloverUsesSiblingPreservingRoot(t *testing.T) {
	s, a := agentStoreFixture(t, 1, 1)
	first, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "root", "", "model")
	require.NoError(t, err)
	defer first.Close()
	capAgentAtWarmupLimit(a, first.RegistrationID)
	pinned := make([]*SIWCAgentLease, 0, 2)
	for i := 0; i < 2; i++ {
		l, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(WithSIWCRegistration(t.Context(), first.RegistrationID)), a, "owner", "root", "", "model")
		require.NoError(t, err)
		pinned = append(pinned, l)
	}
	defer closeSIWCLeases(pinned)
	ctx := WithSIWCImmediateAdmission(WithSIWCCapacitySpillover(WithSIWCParentSession(t.Context(), true)))
	policy := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(ctx, "owner", "root", "")
	require.True(t, a.siwcRequestCapacity(policy))
	second, err := s.AcquireSIWCAgent(ctx, a, "owner", "root", "", "model")
	require.NoError(t, err)
	defer second.Close()
	require.NotEqual(t, first.RegistrationID, second.RegistrationID)
	require.Equal(t, "capacity_spillover", second.Reason)
	require.True(t, second.Changed)
	rest := make([]*SIWCAgentLease, 0, 5)
	for i := 0; i < 5; i++ {
		l, err := s.AcquireSIWCAgent(ctx, a, "owner", "root", "", "model")
		require.NoError(t, err)
		rest = append(rest, l)
	}
	defer closeSIWCLeases(rest)
	require.False(t, a.siwcRequestCapacity(policy))
	_, err = s.AcquireSIWCAgent(ctx, a, "owner", "root", "", "model")
	require.ErrorIs(t, err, ErrSIWCAgentBusy)
	_, err = s.AcquireSIWCAgent(WithSIWCRegistration(ctx, first.RegistrationID), a, "owner", "root", "", "model")
	require.ErrorIs(t, err, ErrSIWCAgentBusy, "explicit admin selection must not rotate")
	second.Completed("owner", "second-response")
	closeSIWCLeases(rest)
	rest = nil
	second.Close()
	closeSIWCLeases(pinned)
	pinned = nil
	first.Close()
	third, err := s.AcquireSIWCAgent(ctx, a, "owner", "root", "", "model")
	require.NoError(t, err)
	defer third.Close()
	require.Equal(t, first.RegistrationID, third.RegistrationID, "overflow must not move the root binding")
}

func otherSIWCCapacityAccount(t *testing.T, s *Store) *Account {
	t.Helper()
	v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_other", Subject: "other", Email: "other@example.test", AccessToken: "mock-at", RefreshToken: "mock-rt", ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
	fields, err := SIWCCredentialFields(v)
	require.NoError(t, err)
	_, id, _, err := s.db.SaveNewSIWCAuthorization(t.Context(), &database.SIWCRecord{ID: "other", ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}, 0)
	require.NoError(t, err)
	_, err = s.db.SaveSIWCAgentWarmup(t.Context(), id, "other", database.SIWCAgentWarmupState{FirstUsedAtMS: time.Now().Add(-time.Hour).UnixMilli()})
	require.NoError(t, err)
	require.NoError(t, s.LoadAccountByID(t.Context(), id))
	return s.FindByID(id)
}

func TestSIWCCapacitySpilloverPinnedContinuationUsesOtherAccount(t *testing.T) {
	s, a := agentStoreFixture(t, 1)
	other := otherSIWCCapacityAccount(t, s)
	id := other.ID()
	holder, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "root", "", "model")
	require.NoError(t, err)
	defer holder.Close()
	rest := fillSIWCAccount(t, s, a, int(a.GetSIWCDefaultConcurrencyLimit())-1)
	defer closeSIWCLeases(rest)
	s.BindSessionAffinity("root", a, "")
	ctx := WithSIWCCapacitySpillover(t.Context())
	policy := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(ctx, "owner", "root", "")
	for _, blocked := range []bool{true, false} {
		trace := &SelectionTrace{}
		trace.PinAccount(a.ID())
		picked, _, guard := s.NextForContinuationWithDispatchGuard("root", 0, nil, func(candidate *Account) bool { return !blocked || candidate.ID() != id }, policy, trace)
		if blocked {
			require.Nil(t, picked)
			continue
		}
		require.Same(t, other, picked)
		require.True(t, guard.PreservesExisting())
		s.BindSessionAffinityWithGuard("root", picked, "", guard)
		s.Release(picked)
	}
	closeSIWCLeases(rest)
	rest = nil
	holder.Close()
	picked, _, _ := s.nextForSessionWithFilter("root", 0, nil, nil, true, policy)
	require.Same(t, a, picked)
	s.Release(picked)
}

func TestSIWCCapacitySpilloverRequiresCurrentOwnerRejection(t *testing.T) {
	s, a := agentStoreFixture(t, 1)
	b := otherSIWCCapacityAccount(t, s)
	s.BindSessionAffinity("root", a, "")
	policy := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(WithSIWCCapacitySpillover(t.Context()), "owner", "root", "")
	for _, scenario := range []string{"filtered", "excluded", "owner_busy_but_filtered", "owner_newly_available", "stale_root"} {
		t.Run(scenario, func(t *testing.T) {
			trace := &SelectionTrace{}
			trace.Bind(a.ID())
			trace.RejectAccount(b.ID(), "concurrency_exhausted")
			trace.RejectAccount(b.ID(), "siwc_agent_concurrency_exhausted")
			key := "root"
			var exclude map[int64]bool
			var filter AccountFilter
			switch scenario {
			case "filtered", "owner_busy_but_filtered":
				filter = func(c *Account) bool { return c != a }
				if scenario == "owner_busy_but_filtered" {
					holder, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "root", "", "model")
					require.NoError(t, err)
					defer holder.Close()
				}
			case "excluded":
				exclude = map[int64]bool{a.ID(): true}
			case "stale_root":
				key = "unbound"
				filter = func(*Account) bool { return false }
			}
			selected, _, guard := s.NextForContinuationWithDispatchGuard(key, 0, exclude, filter, policy, trace)
			if scenario == "owner_newly_available" {
				require.Same(t, a, selected)
				s.Release(selected)
			} else {
				require.Nil(t, selected)
			}
			require.False(t, guard.PreservesExisting())
		})
	}
}

func TestSIWCCapacityContinuationWaitReturnsBorrowerGuard(t *testing.T) {
	s, a := agentStoreFixture(t, 1)
	b := otherSIWCCapacityAccount(t, s)
	s.BindSessionAffinity("root", a, "")
	holder, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "root", "", "model")
	require.NoError(t, err)
	defer holder.Close()
	aRest := fillSIWCAccount(t, s, a, int(a.GetSIWCDefaultConcurrencyLimit())-1)
	defer closeSIWCLeases(aRest)
	ctx := WithSIWCCapacitySpillover(t.Context())
	policy := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(ctx, "owner", "root", "")
	trace := &SelectionTrace{}
	trace.PinAccount(a.ID())
	busy, err := s.AcquireSIWCAgent(ctx, b, "other-owner", "other-root", "", "model")
	require.NoError(t, err)
	defer busy.Close()
	bRest := fillSIWCAccount(t, s, b, int(b.GetSIWCDefaultConcurrencyLimit())-1)
	defer closeSIWCLeases(bRest)
	type selection struct {
		account *Account
		guard   SessionAffinityGuard
	}
	subscribed, result := make(chan struct{}), make(chan selection, 1)
	var once sync.Once
	filter := func(c *Account) bool {
		if c == a && s.schedulerAvailabilityHub().waiters.Load() > 0 {
			once.Do(func() { close(subscribed) })
		}
		return true
	}
	go func() {
		account, _, guard := s.WaitForContinuationAvailableWithDispatchGuard(ctx, "root", 3*time.Second, 0, nil, filter, policy, trace)
		result <- selection{account, guard}
	}()
	select {
	case <-subscribed:
	case <-result:
		t.Fatal("wait ended while both eligible accounts were full")
	}
	busy.Close()
	closeSIWCLeases(bRest)
	bRest = nil
	got := <-result
	selected, guard := got.account, got.guard
	require.Same(t, b, selected)
	require.Equal(t, a.ID(), guard.PreservedAccountID())
	s.ReleaseForSessionWithGuard(selected, "root", guard)
	require.Zero(t, b.GetOccupiedRequests())
}

func TestSIWCCapacityFreshBorrowerKeepsLocalAndCachedOwner(t *testing.T) {
	fixture, a := agentStoreFixture(t, 1)
	b := otherSIWCCapacityAccount(t, fixture)
	for _, source := range []string{"local", "cached"} {
		t.Run(source, func(t *testing.T) {
			memory := cache.NewMemory(1)
			defer memory.Close()
			s := NewStore(fixture.db, memory, &database.SystemSettings{MaxConcurrency: 1})
			defer s.Stop()
			require.NoError(t, s.LoadAccountByID(t.Context(), a.ID()))
			require.NoError(t, s.LoadAccountByID(t.Context(), b.ID()))
			owner, borrower := s.FindByID(a.ID()), s.FindByID(b.ID())
			s.SetAffinityMode(AffinityModeStrict)
			s.SetSessionSlotBuffer(time.Minute)
			s.SetSessionSlotBufferEnabled(true)
			require.True(t, s.ApplyAccountSessionCapacity(b.ID(), true, 1, 300))
			const key = "ordinary-affinity"
			if source == "local" {
				s.BindSessionAffinity(key, owner, "")
			} else {
				require.NoError(t, memory.SetSessionAffinity(t.Context(), key, cache.SessionAffinityBinding{AccountID: a.ID()}, time.Minute))
			}
			ctx := WithSIWCCapacitySpillover(t.Context())
			policy := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(ctx, "owner", key, "")
			lease, err := s.AcquireSIWCAgent(ctx, owner, "owner", key, "", "model")
			require.NoError(t, err)
			defer lease.Close()
			rest := fillSIWCAccount(t, s, owner, int(owner.GetSIWCDefaultConcurrencyLimit())-1)
			defer closeSIWCLeases(rest)
			selected, url, guard := s.NextForSessionWithDispatchGuard(key, 0, nil, nil, policy)
			require.Same(t, borrower, selected)
			require.Equal(t, owner.ID(), guard.PreservedAccountID())
			require.Zero(t, s.AccountSessionCount(borrower.ID(), time.Now()))
			id, ok := s.LiveSessionAccountID(key, time.Now())
			require.True(t, ok)
			require.Equal(t, owner.ID(), id)
			s.BindSessionAffinityWithGuard(key, selected, url, guard)
			s.ReleaseForSessionWithGuard(selected, key, guard)
			require.Zero(t, borrower.GetOccupiedRequests())
			lease.Close()
			closeSIWCLeases(rest)
			rest = nil
			back, _, nextGuard := s.NextForSessionWithDispatchGuard(key, 0, nil, nil, policy)
			require.Same(t, owner, back)
			require.False(t, nextGuard.PreservesExisting())
			s.Release(back)
		})
	}
}
