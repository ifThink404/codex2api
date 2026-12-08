package antidistill

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConfigCompatibilityAndExplicitEmptyLists(t *testing.T) {
	cfg, err := ParseConfigJSON(true, `{"mode":"block","block_threshold":75}`)
	require.NoError(t, err)
	require.True(t, cfg.Enabled && cfg.ActorQuarantineEnabled && cfg.NearDuplicateEnabled && cfg.KeyAggregateEnabled)
	require.Equal(t, ModeBlock, DefaultConfig().Mode)
	require.False(t, DefaultConfig().Enabled)
	require.Equal(t, 3, cfg.NearDuplicateMaxDistance)
	require.Equal(t, 1024, cfg.CacheEligibleMinTokens)
	require.Equal(t, defaultSharedProxyCIDRs, cfg.SharedProxyCIDRs)
	require.Equal(t, defaultBlockedUAs, cfg.BlockedUAs)
	require.True(t, NewEngine(Config{Enabled: true}).Config().NearDuplicateEnabled)

	empty := `{"blocked_uas":[],"allowed_uas":[],"allowed_api_keys":[],"allowed_ips":[],"shared_proxy_cidrs":[],"actor_quarantine_enabled":false,"near_duplicate_enabled":false,"near_duplicate_max_distance":0,"key_aggregate_enabled":false}`
	cfg, err = ParseConfigJSON(true, empty)
	require.NoError(t, err)
	for _, c := range []Config{cfg, cfg.Normalize(), NewEngine(cfg).Config()} {
		for _, list := range [][]string{c.BlockedUAs, c.AllowedUAs, c.AllowedAPIKeys, c.AllowedIPs, c.SharedProxyCIDRs} {
			require.NotNil(t, list)
			require.Empty(t, list)
		}
		require.False(t, c.NearDuplicateEnabled || c.ActorQuarantineEnabled || c.KeyAggregateEnabled)
		require.Zero(t, c.NearDuplicateMaxDistance)
	}
	for _, encoded := range []string{MarshalConfigJSON(cfg), string(mustJSON(t, cfg))} {
		require.Contains(t, encoded, `"blocked_uas":[]`)
		require.Contains(t, encoded, `"shared_proxy_cidrs":[]`)
		again, err := ParseConfigJSON(true, encoded)
		require.NoError(t, err)
		require.Equal(t, cfg, again)
		require.False(t, NewEngine(again).Evaluate(RequestInput{UserAgent: "e1a-minimal-footprint"}).Flagged)
	}
	// An explicit null is an answer too, and it has to be stored as a list the
	// next load can read back, or the default returns on the next restart.
	cfg, err = ParseConfigJSON(true, `{"blocked_uas":null,"shared_proxy_cidrs":null}`)
	require.NoError(t, err)
	require.Empty(t, cfg.BlockedUAs)
	require.Empty(t, cfg.SharedProxyCIDRs)
	require.Contains(t, MarshalConfigJSON(cfg), `"blocked_uas":[]`)
	// A config that never mentioned them still starts from the shipped lists.
	fresh, err := ParseConfigJSON(true, `{"mode":"block"}`)
	require.NoError(t, err)
	require.Equal(t, defaultBlockedUAs, fresh.BlockedUAs)
	require.Equal(t, defaultSharedProxyCIDRs, fresh.SharedProxyCIDRs)
	_, err = ParseConfigJSON(false, "{")
	require.Error(t, err)
}

func mustJSON(t *testing.T, cfg Config) []byte {
	t.Helper()
	b, err := json.Marshal(cfg)
	require.NoError(t, err)
	return b
}

func TestValidateConfigAndCompiledAllowlist(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AllowedIPs = []string{"::ffff:203.0.113.7", "192.0.2.12/24", "2001:db8:1234::/48"}
	cfg.AllowedUAs = []string{"  MyCLIENT/ ", "myclient/"}
	cfg.AllowedAPIKeys = []string{"42", "Assigned"}
	require.NoError(t, ValidateConfig(cfg))
	require.Greater(t, len(DefaultSoftRefusalMessage), 4000)
	require.LessOrEqual(t, len(DefaultSoftRefusalMessage), MaxSoftRefusalMessageBytes)
	oversized := cfg
	oversized.SoftRefusalMessage = strings.Repeat("a", MaxSoftRefusalMessageBytes+1)
	require.ErrorContains(t, ValidateConfig(oversized), "soft_refusal_message")
	e := NewEngine(cfg)
	require.Equal(t, []string{"MyCLIENT/"}, e.Config().AllowedUAs)
	for _, ip := range []string{"203.0.113.7", "::ffff:192.0.2.55", "192.0.2.88:443", "2001:db8:1234::1234"} {
		d, h := e.BeginTurn(RequestInput{ClientIP: ip, UserAgent: "lm-eval/1"})
		require.False(t, d.Flagged, ip)
		require.Empty(t, h.ActorKey)
	}
	for _, in := range []RequestInput{{APIKeyID: 42, UserAgent: "lm-eval"}, {APIKeyName: "aSSigned", UserAgent: "lm-eval"}, {UserAgent: "MYCLIENT/lm-eval"}} {
		require.False(t, e.Evaluate(in).Flagged)
	}
	require.True(t, e.Evaluate(RequestInput{ClientIP: "203.0.113.8", UserAgent: "lm-eval"}).Blocked)
	for _, change := range []func(*Config){
		func(c *Config) { c.Mode = "invalid" }, func(c *Config) { c.BlockStatusCode = 200 },
		func(c *Config) { c.AllowedIPs = []string{"invalid"} }, func(c *Config) { c.SharedProxyCIDRs = []string{"10.0.0.0/44"} },
	} {
		bad := cfg
		change(&bad)
		require.Error(t, ValidateConfig(bad))
	}
	bad := cfg
	for _, bound := range bad.bounds() {
		original := *bound.value
		*bound.value = bound.low - 1
		require.ErrorContains(t, ValidateConfig(bad), bound.name)
		*bound.value = bound.high + 1
		require.ErrorContains(t, ValidateConfig(bad), bound.name)
		*bound.value = original
	}
}

func TestPublishedConfigOwnsEverySlice(t *testing.T) {
	c := DefaultConfig()
	c.AllowedIPs = []string{"203.0.113.3"}
	c.AllowedUAs = []string{"foo"}
	c.AllowedAPIKeys = []string{"key"}
	e := NewEngine(c)
	original := e.Config()
	require.Equal(t, c, original)
	for _, copy := range []Config{c, e.Config(), e.StatsSnapshot(testTime).Config} {
		for _, list := range [][]string{copy.BlockedUAs, copy.AllowedUAs, copy.AllowedAPIKeys, copy.AllowedIPs, copy.SharedProxyCIDRs} {
			list[0] = "corruption"
		}
	}
	require.Equal(t, original, e.Config())
	require.True(t, slices.Equal(defaultSharedProxyCIDRs, original.SharedProxyCIDRs))
}

func TestBlockStatusCodeAccepts400(t *testing.T) {
	cfg := DefaultConfig()
	for _, code := range []int{400, 403, 429} {
		cfg.BlockStatusCode = code
		require.NoError(t, ValidateConfig(cfg), code)
		e := NewEngine(cfg)
		require.Equal(t, code, e.Config().BlockStatusCode, "normalization must keep %d", code)
	}
	for _, code := range []int{200, 401, 500} {
		cfg.BlockStatusCode = code
		require.Error(t, ValidateConfig(cfg), code)
	}
}

func TestGatewayUserKeyIDConfig(t *testing.T) {
	cfg := DefaultConfig()
	require.NotContains(t, MarshalConfigJSON(cfg), "gateway_user_key_ids")
	legacy := NewEngine(cfg)
	now := time.Now()
	header := legacy.warmHeader(now)
	c := cfg.Normalize()
	require.Equal(t, digestPolicy([]any{"ua/v1", c.Enabled, c.KeyAggregateEnabled, c.WindowSeconds, c.CacheEligibleMinTokens,
		c.AllowedUAs, c.BlockedUAs, c.AllowedAPIKeys, c.AllowedIPs, c.GatewayUAs, c.MonitorProbeUAs, c.ScriptSDKUAs, c.SharedProxyCIDRs}), header.UA)
	cfg.GatewayUserKeyIDs = []string{"9", "1", "9"}
	compiled := compileConfig(cfg)
	require.Equal(t, []string{"1", "9"}, compiled.GatewayUserKeyIDs)
	require.Equal(t, map[int64]struct{}{1: {}, 9: {}}, compiled.gatewayUserKeyIDs)
	cfg.GatewayUserKeyIDs[1] = "5"
	require.Equal(t, "1", compiled.GatewayUserKeyIDs[0])
	require.NotEqual(t, legacy.LearningPolicyID(), compiled.policyID)
	require.Equal(t, header, NewEngine(compiled.Config).warmHeader(now))
	cfg.GatewayUserKeyIDs = []string{}
	require.Equal(t, legacy.LearningPolicyID(), compileConfig(cfg).policyID)
	require.Equal(t, header.UA, NewEngine(cfg).warmHeader(now).UA)
	for _, bad := range []string{"name", "", "0", "-1", "+1", "01", " 2", "9223372036854775808"} {
		cfg.GatewayUserKeyIDs = []string{"9", bad}
		require.Error(t, ValidateConfig(cfg))
		require.Empty(t, compileConfig(cfg).gatewayUserKeyIDs)
		raw, err := json.Marshal(cfg)
		require.NoError(t, err)
		_, err = ParseConfigJSON(false, string(raw))
		require.Error(t, err)
	}
}

func TestGatewayTrustChangesPreserveAnonymousWarmQuarantine(t *testing.T) {
	now := time.Now()
	cfg := recoveryConfig()
	saved := recoveryFixture(t, NewEngine(cfg), now)
	in := RequestInput{APIKeyID: 1, Model: "fixture", Endpoint: "/v1/responses", ClientIP: "192.0.2.2",
		UserAgent: "recovery-fixture", MessageCount: 1, PromptText: strings.Repeat("ordinary text ", 25), Now: now}
	before := prepareRequest(in, compileConfig(cfg))
	cfg.GatewayUserKeyIDs = []string{"1"}
	engine := NewEngine(cfg)
	counts, quality := engine.RestoreWarm(saved, now, true)
	require.Equal(t, "warm", quality)
	require.Equal(t, 1, counts.UA)
	require.Equal(t, 1, counts.Pipelines)
	for _, trust := range [][]string{{"1"}, nil, {"1"}} {
		cfg.GatewayUserKeyIDs = trust
		engine.UpdateConfig(cfg)
		in.GatewayUserID = 0
		after := prepareRequest(in, engine.cfg.Load())
		// Only the diagnostic counter distinguishes a missing header on a configured key.
		require.Equal(t, len(trust) != 0, after.gatewayFallback)
		after.gatewayFallback = before.gatewayFallback
		require.Equal(t, before, after)
		d, _ := engine.BeginTurn(in)
		require.True(t, d.Blocked)
		in.GatewayUserID = 17
		d, h := engine.BeginTurn(in)
		require.Equal(t, len(trust) == 0, d.Blocked)
		engine.FinishTurn(h, TurnOutcome{Now: now})
	}
}
