package antidistill

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// A stored setting is an answer. Clearing a list must survive every reload,
// in whichever shape the store happened to keep it.
func TestClearedListsSurviveReload(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		want      int
	}{
		{"explicitly cleared", `{"mode":"block","gateway_uas":[],"shared_proxy_cidrs":[],"blocked_uas":[]}`, 0},
		{"explicit null", `{"mode":"block","gateway_uas":null,"shared_proxy_cidrs":null,"blocked_uas":null}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseConfigJSON(true, tc.raw)
			require.NoError(t, err)
			require.Len(t, cfg.GatewayUAs, tc.want)
			require.Len(t, cfg.SharedProxyCIDRs, tc.want)
			require.Len(t, cfg.BlockedUAs, tc.want)

			// Reloading what was written back must not reintroduce them.
			for range 3 {
				cfg, err = ParseConfigJSON(true, MarshalConfigJSON(cfg))
				require.NoError(t, err)
				require.Empty(t, cfg.GatewayUAs, "a cleared gateway list must stay cleared")
				require.Empty(t, cfg.SharedProxyCIDRs)
				require.Empty(t, cfg.BlockedUAs)
			}
		})
	}
}

// A config that never carried these fields still starts from the defaults.
func TestNewInstallStillGetsDefaults(t *testing.T) {
	cfg, err := ParseConfigJSON(true, "")
	require.NoError(t, err)
	require.NotEmpty(t, cfg.BlockedUAs, "a new install keeps its shipped lists")
	require.NotEmpty(t, cfg.MonitorProbeUAs)
	require.NotEmpty(t, cfg.ScriptSDKUAs)

	absent, err := ParseConfigJSON(true, `{"mode":"block","block_threshold":70}`)
	require.NoError(t, err)
	require.NotEmpty(t, absent.BlockedUAs, "a stored config predating a list keeps the default")
}

// Every switch an operator can set has to read back as it was set.
func TestSwitchesSurviveReload(t *testing.T) {
	for _, on := range []bool{false, true} {
		raw, err := json.Marshal(map[string]any{
			"mode": "block", "key_aggregate_enabled": on, "actor_quarantine_enabled": on,
			"near_duplicate_enabled": on, "near_duplicate_max_distance": 2, "cache_eligible_min_tokens": 1024,
		})
		require.NoError(t, err)
		cfg, err := ParseConfigJSON(true, string(raw))
		require.NoError(t, err)
		for range 3 {
			require.Equal(t, on, cfg.KeyAggregateEnabled, "key aggregate must read back as set")
			require.Equal(t, on, cfg.ActorQuarantineEnabled)
			require.Equal(t, on, cfg.NearDuplicateEnabled)
			cfg, err = ParseConfigJSON(true, MarshalConfigJSON(cfg))
			require.NoError(t, err)
		}
	}
}
