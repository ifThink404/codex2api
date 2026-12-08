package database

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSessionSIWCMigrationAtomicEpoch(t *testing.T) {
	for _, scenario := range []string{"native", "bps", "siwc", "no_reset", "no_epoch", "reverse", "stale"} {
		t.Run(scenario, func(t *testing.T) {
			f := newSessionAccountFailoverFixture(t)
			f.record.UpstreamMode = "native"
			if scenario == "bps" || scenario == "siwc" {
				f.record.UpstreamMode = scenario
			}
			if scenario == "reverse" {
				f.record.UpstreamMode = "siwc"
			}
			state, err := json.Marshal(f.record)
			require.NoError(t, err)
			_, err = f.db.conn.ExecContext(t.Context(), "UPDATE codex_session_continuity SET state=$2 WHERE root_key=$1", f.input.RootKey, string(state))
			require.NoError(t, err)
			f.input.UpstreamMode = "siwc"
			f.input.ResetOutboundWindow = true
			f.input.LossyContextRestart = true
			f.input.PreserveRestartInput = true
			f.input.WindowThreadID = "thread"
			f.input.WindowNumber = 8
			switch scenario {
			case "no_reset":
				f.input.ResetOutboundWindow = false
			case "no_epoch":
				f.input.LossyContextRestart = false
			case "reverse":
				f.input.UpstreamMode = "native"
			case "stale":
				f.input.ExpectedGeneration++
			}
			before := f.snapshot(t)
			record, grant, err := f.db.SwitchSessionContinuityAccount(t.Context(), f.input)
			if scenario == "no_reset" || scenario == "no_epoch" || scenario == "reverse" || scenario == "stale" {
				require.Error(t, err)
				require.Equal(t, before, f.snapshot(t))
				return
			}
			require.NoError(t, err)
			require.Equal(t, "siwc", record.UpstreamMode)
			require.Equal(t, f.input.AccountID, grant.OwnerAccountID)
			require.True(t, record.PreserveRestartInput)
			require.Equal(t, f.record.FailoverCount+1, record.FailoverCount)
		})
	}
}
