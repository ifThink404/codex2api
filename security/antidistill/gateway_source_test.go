package antidistill

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGatewaySourcePartitions(t *testing.T) {
	cfg := recoveryConfig()
	cfg.GatewayUserKeyIDs = []string{"23"}
	compiled := compileConfig(cfg)
	in := requestFor("go-http-client/1.1", "192.0.2.1", strings.Repeat("source partition example ", 22))
	in.SystemPromptHash = "template"
	in.SystemPromptBytes = 400
	legacy := prepareRequest(in, compiled)
	require.True(t, legacy.shared)
	in.GatewayUserID = 12
	p := prepareRequest(in, compiled)
	require.Equal(t, "k23|gw:12", p.key)
	require.False(t, p.verified || p.trusted || p.shared || p.gateway)
	require.True(t, p.bareStateless)
	in.ClientIP, in.UserAgent = "192.0.2.2", "changed"
	require.Equal(t, p.key, prepareRequest(in, compiled).key)
	in.ClientIP, in.UserAgent = "192.0.2.1", "go-http-client/1.1"
	in.GatewayUserID = 13
	for _, other := range []preparedRequest{legacy, prepareRequest(in, compiled)} {
		require.NotEqual(t, p.prompt.context, other.prompt.context)
		require.NotEqual(t, p.uaHash, other.uaHash)
		require.NotEqual(t, p.systemHash, other.systemHash)
		require.NotEqual(t, p.modelContext, other.modelContext)
		require.Equal(t, p.globalModelContext, other.globalModelContext)
		require.Positive(t, p.vpCount)
		require.NotEqual(t, p.vpKeys[0], other.vpKeys[0])
	}
	in.APIKeyID = 24
	require.Equal(t, BuildActorKey(24, "", in.ClientIP, in.UserAgent), prepareRequest(in, compiled).key)
	in.APIKeyID, in.VerifiedUserID = 23, "signed"
	require.Equal(t, BuildActorKey(23, "signed", in.ClientIP, in.UserAgent), prepareRequest(in, compiled).key)
}

func TestGatewayQuarantineAndWarmCacheProof(t *testing.T) {
	cfg := recoveryConfig()
	cfg.GatewayUserKeyIDs = []string{"23"}
	e := NewEngine(cfg)
	in := requestFor("go-http-client/1.1", "192.0.2.1", strings.Repeat("solve a long example problem ", 20))
	in.GatewayUserID, in.ReasoningEffort = 1, "high"
	triggerRollout(t, e, in)
	in.ClientIP = "192.0.2.9"
	d, _ := e.BeginTurn(in)
	require.True(t, d.Blocked)
	for _, source := range []int64{2, 0} {
		in.GatewayUserID = source
		d, h := e.BeginTurn(in)
		require.False(t, d.Blocked)
		e.FinishTurn(h, deliveredAt(in.Now))
	}

	e = NewEngine(cfg)
	in.GatewayUserID = 1
	in.SessionID, in.SessionFromCacheKeyOnly = "common-cache", true
	_, h := e.BeginTurn(in)
	out := deliveredAt(in.Now)
	out.CachedTokens = 5
	e.FinishTurn(h, out)
	saved := e.SnapshotWarm(in.Now)
	restarted := NewEngine(cfg)
	restarted.RestoreWarm(saved, in.Now.Add(time.Second), true)
	for _, engine := range []*Engine{e, restarted} {
		for _, source := range []int64{1, 2, 0} {
			in.GatewayUserID = source
			d, h := engine.BeginTurn(in)
			require.Equal(t, source != 1, d.BareStateless)
			engine.FinishTurn(h, TurnOutcome{Now: in.Now})
		}
	}
}

func TestGatewayPipelineKeepsUsersAndFallbackSeparate(t *testing.T) {
	cfg := scoringConfig()
	cfg.GatewayUserKeyIDs = []string{"7"}
	// Keep actor frequency below its threshold to exercise the pipeline path.
	cfg.BurstMinRequests, cfg.ShortBurstMinRequests = 200, 100
	engine := NewEngine(cfg)
	for i := range 60 {
		at := testTime.Add(time.Duration(i) * time.Second)
		in := behindSharedProxy("ForumFeedMonitor/1.0", fmt.Sprintf("Summarise forum thread %d.", i), i, at)
		in.GatewayUserID = 1
		dec, turn := engine.BeginTurn(in)
		if dec.Blocked {
			require.NotNil(t, dec.ScoreExplanation.PipelineScoreDetail)
			require.Equal(t, "pipeline", dec.QuarantineScope)
			for _, other := range []int64{2, 0} {
				in.GatewayUserID = other
				d, h := engine.BeginTurn(in)
				require.False(t, d.Blocked)
				engine.FinishTurn(h, deliveredAt(at))
			}
			in.GatewayUserID = 1
			again, _ := engine.BeginTurn(in)
			require.True(t, again.Quarantined)
			require.Equal(t, "pipeline", again.QuarantineScope)
			return
		}
		engine.FinishTurn(turn, TurnOutcome{Now: at, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 2218, CompletionTokens: 92})
	}
	t.Fatal("metered requests from the same gateway user never triggered pipeline enforcement")
}

func TestGatewayTurnStats(t *testing.T) {
	cfg := recoveryConfig()
	cfg.GatewayUserKeyIDs = []string{"23"}
	serving, shadow := NewEngine(cfg), NewEngine(cfg)
	serving.SetWarmShadow(shadow)
	in := requestFor("", "192.0.2.1", "small prompt")
	for _, c := range []struct {
		key, gateway int64
		signed       string
	}{{23, 6, ""}, {23, 0, ""}, {23, -1, ""}, {23, 6, "signed"}, {23, 0, "signed"}, {1, 6, ""}} {
		in.APIKeyID, in.GatewayUserID, in.VerifiedUserID = c.key, c.gateway, c.signed
		_, h := serving.BeginTurn(in)
		serving.FinishTurn(h, deliveredAt(in.Now))
	}
	for _, e := range []*Engine{serving, shadow} {
		stats := e.StatsSnapshot(in.Now)
		require.EqualValues(t, 6, stats.TotalChecked)
		require.EqualValues(t, 1, stats.GatewayUserTurns)
		require.EqualValues(t, 2, stats.GatewayFallbackTurns)
		e.Reset()
		stats = e.StatsSnapshot(in.Now)
		require.Zero(t, stats.GatewayUserTurns)
		require.Zero(t, stats.GatewayFallbackTurns)
	}
}
