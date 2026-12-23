package auth

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func siwcLazySelectionFixture() (*Store, *Account) {
	store, account := newSessionCapacityTestStore(1)
	store.SetLazyMode(true)
	off := false
	account.AccessToken = ""
	account.UpstreamType = UpstreamSIWC
	account.CodexNative = &off
	account.SIWCEnabled = true
	account.SIWCGranted = true
	account.SIWCRegistrationID = "siwc-registration"
	account.SIWCAccessToken = "siwc-at"
	account.SIWCExpiresAt = time.Now().Add(time.Hour)
	return store, account
}

func TestSIWCLazySelectionAcceptsIndependentCredential(t *testing.T) {
	store, account := siwcLazySelectionFixture()
	require.True(t, account.IsAvailable(), "SIWC already passes normal availability")
	trace := &SelectionTrace{}
	trace.EnableCandidateDetails()
	require.True(t, store.accountLazySelectable(account, trace), "SIWC must not require a second native OAuth grant: %+v", trace.Snapshot())
	selected := store.TakePreferredAccountWithDispatch(account.ID(), 0, nil, nil, DispatchPolicyStandard, trace)
	require.Same(t, account, selected, "%+v", trace.Snapshot())
	store.Release(selected)
	selected = store.NextExcludingWithDispatch(0, nil, nil, DispatchPolicyStandard, trace)
	require.Same(t, account, selected, "%+v", trace.Snapshot())
	store.Release(selected)
	require.Zero(t, account.GetActiveRequests())
}

func TestSIWCLazySelectionPreservesAccountRestrictions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Account)
	}{
		{"disabled", func(a *Account) { a.Disabled = 1 }},
		{"paused", func(a *Account) { a.DispatchPaused = 1 }},
		{"error", func(a *Account) { a.Status = StatusError }},
		{"banned", func(a *Account) { a.HealthTier = HealthTierBanned }},
		{"cooldown", func(a *Account) { a.Status = StatusCooldown; a.CooldownUtil = time.Now().Add(time.Hour) }},
		{"route_off", func(a *Account) { a.SIWCEnabled = false }},
		{"grant_missing", func(a *Account) { a.SIWCGranted = false }},
		{"registration_missing", func(a *Account) { a.SIWCRegistrationID = "" }},
		{"token_missing", func(a *Account) { a.SIWCAccessToken = "" }},
		{"quota", func(a *Account) {
			a.UsagePercent7d = 100
			a.UsagePercent7dValid = true
			a.Reset7dAt = time.Now().Add(time.Hour)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, a := siwcLazySelectionFixture()
			tc.change(a)
			require.False(t, store.accountLazySelectable(a))
		})
	}
	store, a := siwcLazySelectionFixture()
	require.Nil(t, store.TakePreferredAccountWithDispatch(a.ID(), 0, map[int64]bool{a.ID(): true}, nil, DispatchPolicyStandard))
	// Supplementing a SIWC record must not remove the old RT-only lazy path.
	a.SIWCEnabled = false
	a.RefreshToken = "native-refresh"
	require.True(t, store.accountLazySelectable(a))
}

func TestSIWCSelectionDiagnosticsOnlyExposeCredentialPresence(t *testing.T) {
	store, a := siwcLazySelectionFixture()
	a.SIWCGranted = false
	trace := &SelectionTrace{}
	trace.EnableCandidateDetails()
	require.False(t, store.accountLazySelectable(a, trace))
	details := trace.CandidateDetails()
	require.Len(t, details.Samples, 1)
	state := details.Samples[0].State
	require.Equal(t, "lazy", state.AvailabilityCheck)
	require.NotNil(t, state.SIWC)
	require.True(t, state.SIWC.AccessTokenPresent)
	require.True(t, state.SIWC.RegistrationPresent)
	require.False(t, state.SIWC.CodexCredentialPresent)
	encoded, err := json.Marshal(details)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "siwc-at")
	require.NotContains(t, string(encoded), "siwc-registration")
	state.SIWC.AccessTokenPresent = false
	require.True(t, trace.CandidateDetails().Samples[0].State.SIWC.AccessTokenPresent, "diagnostic snapshots must not alias retained state")
}
