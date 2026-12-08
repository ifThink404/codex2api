package proxy

import (
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestSIWCAutomaticProbeRejectsNativeAndDisabledGrants(t *testing.T) {
	for _, account := range []*auth.Account{nil, {AccessToken: "native"}, {UpstreamType: auth.UpstreamSIWC, AccessToken: "native", SIWCAccessToken: "sw", SIWCEnabled: false}} {
		_, err := ExecuteSIWCMaintenanceProbe(t.Context(), nil, account, []byte(siwcTestBody("", "hi")), "")
		require.Error(t, err)
	}
	e, a, mock, db := siwcMultiRuntime(t)
	t.Cleanup(e.close)
	for _, id := range []string{"agent-0", "agent-1"} {
		require.NoError(t, db.PatchSIWCAgent(t.Context(), a.ID(), id, map[string]interface{}{"enabled": false}))
	}
	require.NoError(t, e.store.ReloadSIWCAccount(t.Context(), a.ID()))
	_, err := ExecuteSIWCMaintenanceProbe(t.Context(), e.store, a, []byte(siwcTestBody("", "hi")), "")
	require.ErrorContains(t, err, "siwc_agent_unavailable", "automatic probes cannot acquire disabled children")
	require.Empty(t, mock.snapshot())
}
