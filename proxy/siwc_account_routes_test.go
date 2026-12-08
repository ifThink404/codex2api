package proxy

import (
	"context"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCAccountRouteSwitchesAndPinnedSessions(t *testing.T) {
	off, on := false, true
	a := &auth.Account{DBID: 1, AccessToken: "native-token", UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, CodexNative: &off}
	ctx := context.Background()
	require.True(t, RequestUsesSIWC(ctx, a, "gpt-6-astra"))
	require.Equal(t, "siwc", CodexTestModeLabel(ctx, a, "gpt-6-astra"))
	a.CodexNative = &on
	a.CodexBPS = true
	a.SIWCModels = []string{"gpt-6-*"}
	a.CodexNativeModels = []string{"gpt-5.6-*"}
	a.CodexBPSModels = []string{"gpt-6.1-*"}
	for _, tc := range []struct{ model, prior, want string }{
		{"gpt-6-astra", "", "siwc"},
		{"gpt-5.6-sol", "", ""}, // Active SW never falls through its model scope.
		{"gpt-6.1-sol", "", ""},
		{"gpt-5.6-sol", "siwc", ""},
		{"gpt-6-astra", "bps", ""},
	} {
		require.Equal(t, tc.want, selectCodexRoute(a, tc.model, tc.prior, false))
	}
	a.SIWCEnabled = false
	require.False(t, RequestUsesSIWC(ctx, a, "gpt-6-astra"))
	pinned := context.WithValue(ctx, sessionOutboundEpochContextKey{}, &sessionOutboundEpoch{record: database.SessionContinuityRecord{AccountID: a.ID(), UpstreamMode: "siwc"}})
	_, err := codexRequestRouteMode(pinned, a, "gpt-6-astra")
	require.Error(t, err, "closing the route cannot silently send a SIWC previous ID to Codex")
	for _, mode := range []string{"codex", "bps"} {
		testCtx, err := WithCodexTestMode(ctx, mode)
		require.NoError(t, err)
		require.NoError(t, ValidateCodexTestMode(testCtx, a))
		require.False(t, RequestUsesSIWC(testCtx, a, "gpt-6-astra"))
		require.Equal(t, mode, CodexTestModeLabel(testCtx, a, "gpt-6-astra"))
	}
}

func TestSIWCExplicitTestRouteIsIsolatedFromAccountAndSession(t *testing.T) {
	off := false
	a := &auth.Account{DBID: 3, UpstreamType: auth.UpstreamSIWC, SIWCRegistrationID: "registration", SIWCGranted: true, CodexNative: &off}
	ctx := context.WithValue(context.Background(), sessionOutboundEpochContextKey{}, &sessionOutboundEpoch{record: database.SessionContinuityRecord{AccountID: 3, UpstreamMode: "bps"}})
	ctx, err := WithCodexTestMode(ctx, "siwc")
	require.NoError(t, err)
	require.NoError(t, ValidateCodexTestMode(ctx, a))
	require.Equal(t, "siwc", CodexTestModeLabel(ctx, a, "gpt-6-astra"))
	require.True(t, RequestUsesSIWC(ctx, a, "gpt-6-astra"))
	require.False(t, a.SIWCEnabled, "test override cannot enable production routing")
	require.Equal(t, "bps", outboundEpochFromContext(ctx).record.UpstreamMode)
	for _, other := range []*auth.Account{nil, {UpstreamType: "codex"}, {UpstreamType: auth.UpstreamOpenAIResponses}, {UpstreamType: auth.UpstreamClaude}} {
		require.Error(t, ValidateCodexTestMode(ctx, other))
		require.False(t, RequestUsesSIWC(ctx, other, "gpt-6-astra"))
	}
}
