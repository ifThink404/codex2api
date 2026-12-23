package auth

import (
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestPlusGroupSIWCAccountCodexNativeAndBPSInferenceRemainDisabled(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(store.Stop)
	store.SetGroupName(5, "Plus")

	for _, tc := range []struct {
		name   string
		native *bool
		bps    bool
	}{
		{name: "default", native: new(false), bps: false},
		{name: "nil-native", native: nil, bps: false},
		{name: "stale-native-true", native: new(true), bps: false},
		{name: "stale-bps-true", native: new(false), bps: true},
		{name: "stale-both-true", native: new(true), bps: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &Account{
				DBID:               501,
				UpstreamType:       UpstreamSIWC,
				SIWCEnabled:        true,
				SIWCGranted:        true,
				SIWCRegistrationID: "reg-plus",
				CodexNative:        tc.native,
				CodexBPS:           tc.bps,
				AccessToken:        "native-token",
				RefreshToken:       "refresh-token",
				PlanType:           "plus",
				Status:             StatusReady,
			}
			store.AddAccount(a)
			require.True(t, store.ApplyAccountGroups(a.ID(), []int64{5}))
			for _, related := range []bool{false, true} {
				require.False(t, a.CodexInferenceRouteAllows("native", "gpt-6-astra", related), "Plus SIWC must block native inference")
				require.False(t, a.CodexInferenceRouteAllows("bps", "gpt-6-astra", related), "Plus SIWC must block BPS inference")
			}
			// Production Plus accounts run with codex_native_enabled=false and codex_bps_enabled=false:
			// both management route checks and inference route checks reject native/BPS.
			a.CodexNative = new(false)
			a.CodexBPS = false
			for _, related := range []bool{false, true} {
				require.False(t, a.CodexRouteAllows("native", "gpt-6-astra", related))
				require.False(t, a.CodexRouteAllows("bps", "gpt-6-astra", related))
				require.False(t, a.CodexInferenceRouteAllows("native", "gpt-6-astra", related))
				require.False(t, a.CodexInferenceRouteAllows("bps", "gpt-6-astra", related))
			}
		})
	}
}

func TestMatchAccountGroupNamesInMemory(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(store.Stop)
	store.SetGroupName(5, "Plus")
	store.SetGroupName(6, "sw")

	a := &Account{DBID: 601, UpstreamType: UpstreamSIWC, SIWCEnabled: true}
	store.AddAccount(a)
	isPlus := func(name string) bool { return strings.EqualFold(strings.TrimSpace(name), "plus") }

	require.False(t, store.MatchAccountGroupNames(a, isPlus))
	require.True(t, store.ApplyAccountGroups(a.ID(), []int64{6, 5}))
	require.True(t, store.MatchAccountGroupNames(a, isPlus))
	store.SetGroupName(5, "renamed")
	require.False(t, store.MatchAccountGroupNames(a, isPlus))
	store.SetGroupName(5, " PLUS ")
	require.True(t, store.MatchAccountGroupNames(a, isPlus))
	store.DeleteGroupName(5)
	require.False(t, store.MatchAccountGroupNames(a, isPlus))
	require.False(t, store.MatchAccountGroupNames(nil, isPlus))
	require.False(t, (*Store)(nil).MatchAccountGroupNames(a, isPlus))
}

func TestFindAccountGroupInMemory(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(store.Stop)
	store.SetGroupName(26, "Plus")
	store.SetGroupName(61, "Team")

	a := &Account{DBID: 602, UpstreamType: UpstreamSIWC, SIWCEnabled: true, PlanType: "team"}
	store.AddAccount(a)
	require.True(t, store.ApplyAccountGroups(a.ID(), []int64{61}))

	id, name, ok := store.FindAccountGroup(a, func(id int64, name string) bool {
		return id == 61 || strings.EqualFold(strings.TrimSpace(name), "team")
	})
	require.True(t, ok)
	require.Equal(t, int64(61), id)
	require.Equal(t, "Team", name)

	// ID lookup still works if the group name snapshot is missing.
	store.DeleteGroupName(61)
	id, name, ok = store.FindAccountGroup(a, func(id int64, _ string) bool { return id == 61 })
	require.True(t, ok)
	require.Equal(t, int64(61), id)
	require.Empty(t, name)

	_, _, ok = store.FindAccountGroup(a, func(_ int64, name string) bool {
		return strings.EqualFold(name, "team")
	})
	require.False(t, ok)

	_, _, ok = store.FindAccountGroup(nil, func(int64, string) bool { return true })
	require.False(t, ok)
	_, _, ok = (*Store)(nil).FindAccountGroup(a, func(int64, string) bool { return true })
	require.False(t, ok)
}
