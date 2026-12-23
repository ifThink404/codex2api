package database

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSWIsolationBPSPatchDoesNotEnableNative(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		merged := mergeCodexRouteCredentials(map[string]interface{}{"siwc_enabled": true, "access_token": "keep-for-quota"}, map[string]interface{}{"codex_bps_enabled": enabled})
		require.Equal(t, false, merged["codex_native_enabled"])
		require.Equal(t, "keep-for-quota", merged["access_token"])
	}
	merged := mergeCodexRouteCredentials(map[string]interface{}{"siwc_enabled": true}, map[string]interface{}{"codex_native_enabled": true, "codex_bps_enabled": false, "siwc_enabled": false})
	require.Equal(t, true, merged["codex_native_enabled"], "explicit administrator route change wins")
}

func TestSWIsolationMigrationCommitGuards(t *testing.T) {
	for _, scenario := range []string{"authorized", "no_authorization", "other_account", "preserve_opaque", "no_restart", "no_window_reset"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newSessionAccountFailoverFixture(t)
			key := "sw-mode-" + scenario
			before := SessionContinuityRecord{AccountID: 1, UpstreamMode: "siwc", LastSeen: time.Now()}
			_, err := fixture.db.CommitSessionContinuity(t.Context(), key, before)
			require.NoError(t, err)
			input := SessionAccountFailover{RootKey: key, ExpectedAccountID: 1, AccountID: 1, UpstreamMode: "native", SameAccountModeChange: true, ResetOutboundWindow: true, DeferOutboundWindow: true, LossyContextRestart: true}
			switch scenario {
			case "no_authorization":
				input.SameAccountModeChange = false
			case "other_account":
				input.AccountID = 2
			case "preserve_opaque":
				input.PreserveRestartInput = true
			case "no_restart":
				input.LossyContextRestart = false
			case "no_window_reset":
				input.ResetOutboundWindow, input.DeferOutboundWindow = false, false
			}
			_, _, err = fixture.db.SwitchSessionContinuityAccount(t.Context(), input)
			if scenario == "authorized" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				after, found, err := fixture.db.ReadSessionContinuity(t.Context(), key)
				require.NoError(t, err)
				require.True(t, found)
				require.Equal(t, "siwc", after.UpstreamMode)
				require.Zero(t, after.FailoverCount)
			}
		})
	}
}
