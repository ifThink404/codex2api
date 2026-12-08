package auth

import (
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSWIsolationLegacyNativeDefault(t *testing.T) {
	for _, sw := range []bool{false, true} {
		for _, bps := range []bool{false, true} {
			for _, explicit := range []*bool{nil, new(false), new(true)} {
				row := &database.AccountRow{Credentials: map[string]interface{}{"siwc_enabled": sw, "codex_bps_enabled": bps}}
				if explicit != nil {
					row.Credentials[CodexNativeEnabledCredentialKey] = *explicit
				}
				want := !sw && !bps
				if explicit != nil {
					want = *explicit
				}
				require.Equal(t, want, CodexNativeEnabledValue(row))
				a := &Account{UpstreamType: UpstreamSIWC, SIWCEnabled: sw, CodexBPS: bps, CodexNative: CodexNativeEnabledFromRow(row), AccessToken: "management-token"}
				require.Equal(t, want, a.CodexRouteAllows("native", "gpt-6-astra", false))
				require.Equal(t, !sw && want, a.CodexInferenceRouteAllows("native", "gpt-6-astra", false))
			}
		}
	}
}
