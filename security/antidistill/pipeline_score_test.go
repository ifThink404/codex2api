package antidistill

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// scoringConfig enables the additive pipeline score on top of the enforcing
// virtual pipeline layer.
func scoringConfig() Config {
	cfg := blockConfig()
	cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
	cfg.PipelineScoring.Enabled = true
	return cfg
}

// behindSharedProxy mirrors the production shape: every tenant arrives from the
// relay's docker gateway, so no actor-level signal can be used.
func behindSharedProxy(ua, text string, i int, at time.Time) RequestInput {
	in := requestFor(ua, "172.17.0.1", text)
	in.APIKeyID = 7
	// Layer 0 normalizer output: one stable, non-generic system skeleton shared
	// by every request, which is what groups them into a single pipeline.
	in.SystemSkeletonHash = [16]byte{'f', 'o', 'r', 'u', 'm', 'f', 'e', 'e', 'd', 1, 2, 3, 4, 5, 6, 7}
	in.SystemStableBytes = 2600
	in.SystemStableTokens = 90
	in.Now = at
	_ = i
	return in
}

// The reported bypass: distinct prompts, a fixed system skeleton, 100% cache
// misses, non-streaming, large input and tiny output. The strict gates all
// require a heavy output, so the pipeline never enforced.
func TestPipelineScoreBlocksLargeInputSmallOutputHarvest(t *testing.T) {
	for _, tc := range []struct {
		name      string
		enabled   bool
		wantBlock bool
	}{
		{"scoring off keeps the old behaviour", false, false},
		{"scoring on blocks the pipeline", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := scoringConfig()
			cfg.PipelineScoring.Enabled = tc.enabled
			e := NewEngine(cfg)
			blocked := false
			for i := range 60 {
				at := testTime.Add(time.Duration(i) * 500 * time.Millisecond)
				in := behindSharedProxy("ForumFeedMonitor/1.0", fmt.Sprintf("Summarise forum thread %d and label its sentiment.", i), i, at)
				d, h := e.BeginTurn(in)
				if d.Blocked {
					blocked = true
					detail := d.ScoreExplanation.PipelineScoreDetail
					require.NotNil(t, detail)
					require.False(t, detail.StrictReady)
					require.True(t, detail.AdditiveReady)
					sum := 0
					for _, trait := range detail.Traits {
						sum += trait.Contribution
					}
					require.Equal(t, detail.Score, sum)
					require.Equal(t, "big_in_small_out", detail.Traits[2].ID)
					require.Equal(t, detail.Samples, detail.Traits[2].Observed)
					require.True(t, detail.Traits[2].Matched)
					require.GreaterOrEqual(t, detail.Score, detail.Threshold)
					original := *detail
					detail.Traits[0].Observed = -1
					again, _ := e.BeginTurn(in)
					require.True(t, again.Quarantined)
					require.Equal(t, "inherited", again.ScoreExplanation.Source)
					require.Equal(t, original, *again.ScoreExplanation.PipelineScoreDetail)
					snap := e.StatsSnapshot(at)
					require.NotEmpty(t, snap.VirtualPipelines.TopCandidates)
					require.NotNil(t, snap.VirtualPipelines.TopCandidates[0].PipelineScoreDetail)
					break
				}
				e.FinishTurn(h, TurnOutcome{
					Now: at, Delivered: true, HasUsage: true, StatusCode: 200,
					PromptTokens: 2218, CachedTokens: 0, CompletionTokens: 92, ReasoningTokens: 0,
				})
			}
			require.Equal(t, tc.wantBlock, blocked)
		})
	}
}

// Normal assistant traffic on the same key and the same shared proxy keeps
// scoring negative: it streams, it hits the cache and it carries a session.
func TestPipelineScoreLeavesNormalTrafficAlone(t *testing.T) {
	e := NewEngine(scoringConfig())
	for i := range 60 {
		at := testTime.Add(time.Duration(i) * time.Second)
		in := behindSharedProxy("Codex Desktop/0.171.0", fmt.Sprintf("Please continue refactoring step %d.", i), i, at)
		in.Stream = true
		in.MessageCount = 4
		d, h := e.BeginTurn(in)
		require.False(t, d.Blocked, "normal turn %d must not be blocked", i)
		e.FinishTurn(h, TurnOutcome{
			Now: at, Delivered: true, HasUsage: true, StatusCode: 200,
			PromptTokens: 9000, CachedTokens: 7200, CompletionTokens: 420,
		})
	}
}

func TestPipelineScoreWeightsAreConfigurable(t *testing.T) {
	// Zeroing the traits of the reported pattern must stop enforcing it.
	cfg := scoringConfig()
	cfg.PipelineScoring.BigInSmallOutWeight = 0
	cfg.PipelineScoring.ZeroCacheWeight = 0
	cfg.PipelineScoring.DistinctWeight = 0
	cfg.PipelineScoring.NonStreamWeight = 0
	cfg.PipelineScoring.BurstWeight = 0
	e := NewEngine(cfg)
	for i := range 60 {
		at := testTime.Add(time.Duration(i) * 500 * time.Millisecond)
		in := behindSharedProxy("ForumFeedMonitor/1.0", fmt.Sprintf("Summarise forum thread %d.", i), i, at)
		d, h := e.BeginTurn(in)
		require.False(t, d.Blocked, "all weights zeroed: turn %d must pass", i)
		e.FinishTurn(h, TurnOutcome{
			Now: at, Delivered: true, HasUsage: true, StatusCode: 200,
			PromptTokens: 2218, CachedTokens: 0, CompletionTokens: 92,
		})
	}
}

func TestPipelineScoreThresholdRandomization(t *testing.T) {
	cfg := scoringConfig()
	cfg.ScoreRandomization.Enabled = true
	cfg.ScoreRandomization.Percent = 20
	cfg.ScoreRandomization.Seed = "unit-test-seed"
	compiled := compileConfig(cfg)
	base := cfg.PipelineScoring.Threshold
	lo, hi := base-base*20/100, base+base*20/100

	seen := map[int]bool{}
	for i := range 64 {
		st := &virtualPipelineState{}
		st.key.context = uint64(i)
		st.key.id[0] = byte(i)
		got := st.scoreThreshold(testTime.Unix(), compiled)
		require.GreaterOrEqual(t, got, lo)
		require.LessOrEqual(t, got, hi)
		// Stable within one rotation window.
		require.Equal(t, got, st.scoreThreshold(testTime.Unix()+30, compiled))
		seen[got] = true
	}
	require.Greater(t, len(seen), 3, "jitter must spread thresholds across pipelines")

	// A later epoch re-rolls the offset for at least some pipelines.
	rotated := 0
	for i := range 64 {
		st := &virtualPipelineState{}
		st.key.context = uint64(i)
		st.key.id[0] = byte(i)
		now := testTime.Unix()
		if st.scoreThreshold(now, compiled) != st.scoreThreshold(now+int64(cfg.ScoreRandomization.RotationMinutes)*60, compiled) {
			rotated++
		}
	}
	require.Greater(t, rotated, 0, "rotation must change thresholds")

	// Disabled randomization returns the configured threshold unchanged.
	plain := compileConfig(scoringConfig())
	st := &virtualPipelineState{}
	require.Equal(t, base, st.scoreThreshold(testTime.Unix(), plain))
}

func TestPipelineScoringConfigValidation(t *testing.T) {
	cfg := scoringConfig()
	require.NoError(t, ValidateConfig(cfg))
	for name, mutate := range map[string]func(*Config){
		"min samples too low":  func(c *Config) { c.PipelineScoring.MinSamples = 2 },
		"threshold too low":    func(c *Config) { c.PipelineScoring.Threshold = 1 },
		"percent out of range": func(c *Config) { c.PipelineScoring.ZeroCachePercent = 140 },
		"positive weight sign": func(c *Config) { c.PipelineScoring.CacheHitWeight = 25 },
		"jitter too wide":      func(c *Config) { c.ScoreRandomization.Percent = MaxScoreRandomizationPercent + 1 },
	} {
		bad := cfg
		mutate(&bad)
		require.Error(t, ValidateConfig(bad), name)
	}
	// Defaults survive a normalize round trip.
	normalized := scoringConfig().Normalize()
	require.Equal(t, DefaultPipelineScoringConfig().Threshold, normalized.PipelineScoring.Threshold)
	require.Equal(t, DefaultPipelineScoringConfig().CacheHitWeight, normalized.PipelineScoring.CacheHitWeight)
}

// The gateway User-Agent list is what suppresses actor-level signals for a
// relay that fronts many tenants. It must be configurable: a relay that
// rewrites every tenant's UA to its own turns that exemption into cover.
func TestGatewayUAListIsConfigurable(t *testing.T) {
	burstFrom := func(cfg Config, ua string) bool {
		e := NewEngine(cfg)
		blocked := false
		for i := range 40 {
			at := testTime.Add(time.Duration(i) * 200 * time.Millisecond)
			in := requestFor(ua, "203.0.113.9", fmt.Sprintf("Unrelated question number %d about a topic.", i))
			in.APIKeyID = 7
			in.Now = at
			d, h := e.BeginTurn(in)
			if d.Blocked {
				blocked = true
				break
			}
			e.FinishTurn(h, TurnOutcome{
				Now: at, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 4000, CachedTokens: 0, CompletionTokens: 2600, ReasoningTokens: 900,
			})
		}
		return blocked
	}
	cfg := blockConfig()
	// Default: a gateway UA is exempt from the actor-level signals.
	require.False(t, burstFrom(cfg, "Go-http-client/2.0"), "gateway UA must stay exempt by default")
	require.True(t, burstFrom(cfg, "SomeScraper/1.0"), "a non-gateway UA must still be caught")

	// Dropping it from the list removes the exemption.
	cfg.GatewayUAs = []string{"fasthttp"}
	require.True(t, burstFrom(cfg, "Go-http-client/2.0"), "removing the UA must remove its exemption")

	// An empty list means no UA is treated as a gateway, and survives a round trip.
	cfg.GatewayUAs = []string{}
	require.Empty(t, cfg.Normalize().GatewayUAs, "an explicitly empty list must not fall back to the defaults")
	require.True(t, burstFrom(cfg, "Go-http-client/2.0"))

	// Normalize no longer reseeds. The defaults belong to a config being
	// created, so a cleared list stays cleared through every later reload.
	cfg.GatewayUAs = nil
	require.Empty(t, cfg.Normalize().GatewayUAs)
	require.Equal(t, defaultGatewayUAs, DefaultConfig().GatewayUAs, "a new config still ships them")
}

func TestScriptAndProbeUAListsAreConfigurable(t *testing.T) {
	cfg := blockConfig()
	cfg.ScriptSDKUAs = []string{"my-sdk/"}
	cfg.MonitorProbeUAs = []string{"my-probe/"}
	compiled := compileConfig(cfg)
	require.Equal(t, []string{"my-sdk/"}, compiled.scriptUA)
	require.Equal(t, []string{"my-probe/"}, compiled.probeUA)

	p := prepareRequest(requestFor("My-SDK/2.0", "203.0.113.9", "hello"), compiled)
	require.True(t, p.script, "a configured SDK UA must score as a script")
	require.False(t, prepareRequest(requestFor("openai/python", "203.0.113.9", "hello"), compiled).script,
		"a UA removed from the list must no longer score as a script")
}

// A conversation anchor is the clearest mark of ordinary traffic: the harvester
// sends neither a session id nor a thread source, so carrying either must pull
// the score down by its configured weight.
func TestPipelineScoreExoneratesSessionAndThreadSource(t *testing.T) {
	score := func(mark func(*RequestInput)) int {
		cfg := scoringConfig()
		cfg.PipelineScoring.Threshold = 10000 // observe the score without enforcing
		e := NewEngine(cfg)
		var at time.Time
		for i := range 24 {
			at = testTime.Add(time.Duration(i) * 500 * time.Millisecond)
			in := behindSharedProxy("ForumFeedMonitor/1.0", fmt.Sprintf("Summarise forum thread %d.", i), i, at)
			mark(&in)
			_, h := e.BeginTurn(in)
			e.FinishTurn(h, TurnOutcome{
				Now: at, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 2218, CachedTokens: 0, CompletionTokens: 92,
			})
		}
		snap := e.StatsSnapshot(at)
		require.NotNil(t, snap.VirtualPipelines)
		require.NotEmpty(t, snap.VirtualPipelines.TopCandidates)
		return snap.VirtualPipelines.TopCandidates[0].Score
	}

	defaults := DefaultPipelineScoringConfig()
	bare := score(func(*RequestInput) {})
	require.Equal(t, defaults.ZeroCacheWeight+defaults.DistinctWeight+defaults.BigInSmallOutWeight+
		defaults.NonStreamWeight+defaults.NoEffortWeight, bare,
		"zero cache + distinct + large-in/small-out + non-stream + no stated effort")

	withSession := score(func(in *RequestInput) { in.SessionID = fmt.Sprintf("thread-%d", in.Now.UnixNano()%7) })
	require.Equal(t, bare+defaults.SessionWeight, withSession, "a session must subtract its weight")

	withThread := score(func(in *RequestInput) { in.ThreadSource = "user" })
	require.Equal(t, bare+defaults.ThreadSourceWeight, withThread, "a thread source must subtract its weight")

	both := score(func(in *RequestInput) {
		in.SessionID, in.ThreadSource = "thread-1", "user"
	})
	require.Equal(t, bare+defaults.SessionWeight+defaults.ThreadSourceWeight, both)
	require.Less(t, both, defaults.Threshold, "ordinary anchored traffic must land below the threshold")

	// A session that is only a prompt_cache_key is not a real anchor.
	require.Equal(t, bare, score(func(in *RequestInput) {
		in.SessionID, in.SessionFromCacheKeyOnly = "static-cache-key", true
	}), "a bare prompt_cache_key must not count as a conversation anchor")
}

// Token shapes are judged per request, so a caller cannot dilute an average by
// mixing in padded or empty turns, and the classic small-prompt/long-answer
// harvest is recognised as its own shape.
func TestPipelineScoreJudgesTokenShapesPerRequest(t *testing.T) {
	// shape returns the pipeline score after 24 turns, each sized by size(i).
	shape := func(size func(i int) (prompt, completion, reasoning int)) int {
		cfg := scoringConfig()
		cfg.PipelineScoring.Threshold = 10000 // observe the score without enforcing
		e := NewEngine(cfg)
		var at time.Time
		for i := range 24 {
			at = testTime.Add(time.Duration(i) * 500 * time.Millisecond)
			in := behindSharedProxy("Harvester/1.0", fmt.Sprintf("Question %d.", i), i, at)
			_, h := e.BeginTurn(in)
			prompt, completion, reasoning := size(i)
			e.FinishTurn(h, TurnOutcome{
				Now: at, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: prompt, CachedTokens: 0, CompletionTokens: completion, ReasoningTokens: reasoning,
			})
		}
		snap := e.StatsSnapshot(at)
		require.NotNil(t, snap.VirtualPipelines)
		require.NotEmpty(t, snap.VirtualPipelines.TopCandidates)
		return snap.VirtualPipelines.TopCandidates[0].Score
	}
	d := DefaultPipelineScoringConfig()
	// Every case below is distinct-prompt, non-streaming and states no effort.
	// A prompt shorter
	// than the cache-eligible floor cannot hit the cache, so the zero-cache
	// trait only applies to the large-prompt cases.
	common := d.DistinctWeight + d.NonStreamWeight + d.NoEffortWeight
	cached := common + d.ZeroCacheWeight

	for _, tc := range []struct {
		name string
		want int
		size func(i int) (int, int, int)
	}{
		{"classic distillation: short prompt, long answer",
			common + d.SmallInBigOutWeight + 45, func(int) (int, int, int) { return 200, 3000, 0 }},
		{"bulk labelling seen in production: large input, tiny output",
			cached + d.BigInSmallOutWeight, func(int) (int, int, int) { return 2218, 92, 0 }},
		{"long prompt with a long answer is neither shape",
			cached, func(int) (int, int, int) { return 50000, 3000, 0 }},
		{"padding half the turns with empty replies misses the share",
			common, func(i int) (int, int, int) {
				if i%2 == 0 {
					return 200, 6000, 0
				}
				return 200, 0, 0
			}},
		{"a short prompt harvesting a long chain of thought",
			common + d.SmallInBigOutWeight + d.HeavyCoTWeight + 45, func(int) (int, int, int) { return 200, 3000, 1200 }},
		// Ordinary high-effort work carries a large context, so its long
		// reasoning must not count as harvesting.
		{"long reasoning on a large prompt is ordinary high-effort work",
			cached, func(int) (int, int, int) { return 50000, 1500, 4000 }},
	} {
		require.Equal(t, tc.want, shape(tc.size), tc.name)
	}
}

// Stating no reasoning effort is evidence of a bare SDK caller, but asking for
// a high one is not evidence of anything: ordinary demanding work does that.
func TestPipelineScoreCountsReasoningEffort(t *testing.T) {
	score := func(effort string) int {
		cfg := scoringConfig()
		cfg.PipelineScoring.Threshold = 10000 // observe the score without enforcing
		e := NewEngine(cfg)
		var at time.Time
		for i := range 24 {
			at = testTime.Add(time.Duration(i) * 500 * time.Millisecond)
			in := behindSharedProxy("Harvester/1.0", fmt.Sprintf("Question %d.", i), i, at)
			in.ReasoningEffort = effort
			_, h := e.BeginTurn(in)
			e.FinishTurn(h, TurnOutcome{
				Now: at, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 2218, CachedTokens: 0, CompletionTokens: 92,
			})
		}
		snap := e.StatsSnapshot(at)
		require.NotNil(t, snap.VirtualPipelines)
		require.NotEmpty(t, snap.VirtualPipelines.TopCandidates)
		return snap.VirtualPipelines.TopCandidates[0].Score
	}
	d := DefaultPipelineScoringConfig()
	shape := d.ZeroCacheWeight + d.DistinctWeight + d.BigInSmallOutWeight + d.NonStreamWeight

	require.Equal(t, shape+d.NoEffortWeight, score(""), "stating no effort counts")
	// Production traffic shows the opposite of the obvious guess: the real
	// users ask for xhigh, while the harvesters ask for medium or nothing.
	require.Equal(t, shape, score("max"), "asking for a high effort is not evidence")
	require.Equal(t, shape, score("medium"), "an ordinary stated effort is not evidence")
}

func TestPipelineScoreDetailReportsUnknownAndSignedContributions(t *testing.T) {
	cfg := compileConfig(scoringConfig())
	st := virtualPipelineState{key: pipelineKey{kind: axisBareTurn}, knownCount: 6, sessionCnt: 6, vetoCount: 3}
	st.outcomes.count = 6
	ev := st.evaluate(0, cfg)
	d := st.scoreObservation(ev).detail(cfg)
	require.False(t, d.AxisAllowsAdditive)
	require.False(t, d.StrictReady)
	require.False(t, d.AdditiveReady)
	require.Equal(t, cfg.PipelineScoring.MinSamples, d.MinSamples)
	require.Equal(t, cfg.PipelineScoring.Enabled, d.ScoringEnabled)
	require.False(t, d.Traits[0].Known)
	require.False(t, d.Traits[1].Known)
	require.False(t, d.Traits[4].Known)
	require.False(t, d.Traits[8].Known)
	require.True(t, d.Traits[9].Known)
	require.True(t, d.Traits[9].Matched)
	require.Equal(t, cfg.PipelineScoring.SessionWeight, d.Traits[9].Contribution)
	require.True(t, d.Traits[11].Matched)
	require.Equal(t, cfg.PipelineScoring.VetoWeight, d.Traits[11].Contribution)
	require.Equal(t, d.Traits[9].Contribution+d.Traits[11].Contribution, d.Score)
}
