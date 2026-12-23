package antidistill

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// This is the deployed scoring shape with fictional keys and no transport
// credentials. All turns are independent, metered completions unless noted.
func reviewConfig() Config {
	c := recoveryConfig()
	c.BlockThreshold, c.WindowSeconds, c.BlockCooldownSeconds = 75, 300, 300
	c.GatewayUserKeyIDs = []string{"23", "24"}
	c.SharedProxyCIDRs = []string{}
	p := &c.PipelineScoring
	p.Enabled, p.MinSamples, p.Threshold = true, 24, 75
	p.ZeroCacheWeight, p.ZeroCachePercent, p.DistinctWeight, p.NoEffortWeight = 50, 95, 5, 25
	p.HeavyOutputTokens, p.SmallInputTokens, p.BigInputTokens, p.SmallOutputTokens = 1500, 800, 800, 100
	p.NonStreamWeight, p.BurstPerMinute = 25, 30
	return c
}

func reviewTurn(i int) RequestInput {
	in := requestFor(fmt.Sprintf("CommunityClient/%d", i), fmt.Sprintf("203.0.113.%d", i%200+1), fmt.Sprintf("请整理第 %d 期读书会通知", i))
	in.APIKeyID, in.Endpoint, in.Model = 23, "/v1/responses", "local"
	in.Stream = true
	in.Now = testTime.Add(time.Duration(i) * time.Second)
	in.SystemPromptHash = "library"
	in.SystemPromptBytes, in.SystemStableBytes, in.SystemStableTokens = 1300, 1300, 142
	in.SystemSkeletonHash = [16]byte{15, 12, 9}
	return in
}

func reviewUsage() TurnOutcome {
	return TurnOutcome{StatusCode: 200, Delivered: true, HasUsage: true, PromptTokens: 1700, CompletionTokens: 260}
}
func reviewDeliver(e *Engine, in RequestInput, o TurnOutcome) Decision {
	d, h := e.BeginTurn(in)
	if !d.Blocked {
		o.Now = in.Now.Add(time.Millisecond)
		e.FinishTurn(h, o)
	}
	return d
}

func TestGroupEvidenceCannotRotateAcrossAxes(t *testing.T) {
	for _, mode := range []string{"live", "untracked-snapshot", "tracked-snapshot", "release", "renew", "ua-first", "missing-axis"} {
		t.Run(mode, func(t *testing.T) {
			cfg := reviewConfig()
			e := NewEngine(cfg)
			if mode == "tracked-snapshot" || mode == "renew" {
				e.TrackWarmTurns()
			}
			makeTurn := func(i int) RequestInput {
				in := reviewTurn(i)
				in.SessionID = "fixed-client-format"
				in.SessionFromCacheKeyOnly = true
				in.HasSessionAnchor = true
				if mode == "ua-first" {
					in.UserAgent = "CommunityClient/1"
				}
				if mode == "missing-axis" && i == 24 {
					in.SessionID = ""
					in.SessionFromCacheKeyOnly = false
					in.HasSessionAnchor = false
				}
				return in
			}
			o := reviewUsage()
			if mode == "ua-first" {
				o.CompletionTokens = 1150
			}
			for i := range 24 {
				require.False(t, reviewDeliver(e, makeTurn(i), o).Blocked)
			}
			first := makeTurn(24)
			d := reviewDeliver(e, first, o)
			require.True(t, d.Blocked)
			if mode == "ua-first" {
				require.Equal(t, "stateless", d.QuarantineScope)
			} else {
				require.Equal(t, "system_skeleton", d.PipelineAxis)
			}
			restoredAt := first.Now.Add(time.Second)
			wait := 301
			if mode == "release" {
				e.ReleaseQuarantines()
			}
			if mode == "renew" {
				retry := makeTurn(200)
				retry.Now = first.Now.Add(270 * time.Second)
				hit := reviewDeliver(e, retry, o)
				require.True(t, hit.Quarantined)
				require.Equal(t, d.DecisionID, hit.OriginDecisionID)
				restoredAt = retry.Now.Add(time.Second)
				wait = 571
			}
			if mode == "tracked-snapshot" || mode == "untracked-snapshot" || mode == "renew" {
				b, err := json.Marshal(e.SnapshotWarm(restoredAt))
				require.NoError(t, err)
				var img WarmImage
				require.NoError(t, json.Unmarshal(b, &img))
				e = NewEngine(cfg)
				counts, quality := e.RestoreWarm(img, restoredAt, true)
				require.Equal(t, "warm", quality)
				require.Positive(t, counts.Quarantines)
			}
			// An alternate axis can no longer recycle the original 24 deliveries.
			for j := range 5 {
				in := makeTurn(100 + j)
				in.Now = first.Now.Add(time.Duration(wait+j) * time.Second)
				if j == 1 {
					in.SystemSkeletonHash = [16]byte{}
					in.SystemStableBytes = 0
					in.SystemPromptHash = ""
					in.SystemPromptBytes = 0
				}
				d := reviewDeliver(e, in, o)
				require.Equal(t, j == 4, d.Blocked, "j=%d %+v", j, d.Signals)
			}
		})
	}
}

func TestEvidenceIgnoresDelayedStartsAndFailedOutcomes(t *testing.T) {
	for _, kind := range []string{"pipeline", "template", "ua"} {
		t.Run(kind, func(t *testing.T) {
			c := reviewConfig()
			c.BlockCooldownSeconds = 30
			e := NewEngine(c)
			n := 24
			o := reviewUsage()
			if kind == "template" {
				n = 12
				o.CompletionTokens = 2600
				o.ReasoningTokens = 1600
			}
			if kind == "ua" {
				o.CompletionTokens = 1150
			}
			turn := func(i int) RequestInput {
				in := reviewTurn(i)
				if kind == "ua" {
					in.UserAgent = "example"
					in.SystemPromptHash = ""
					in.SystemSkeletonHash = [16]byte{}
					in.SystemStableBytes = 0
				}
				return in
			}
			for i := range n - 1 {
				require.False(t, reviewDeliver(e, turn(i), o).Blocked)
			}
			var pending []TurnHandle
			for i := range 6 {
				d, h := e.BeginTurn(turn(n + i))
				require.False(t, d.Blocked)
				pending = append(pending, h)
			}
			require.False(t, reviewDeliver(e, turn(34), o).Blocked)
			require.True(t, reviewDeliver(e, turn(35), o).Blocked)
			for i, h := range pending {
				late := o
				late.Now = turn(66 + i).Now
				e.FinishTurn(h, late)
				e.FinishTurn(h, late)
			}
			for i := range 3 {
				failed := o
				switch i {
				case 0:
					failed.Delivered = false
				case 1:
					failed.HasUsage = false
				case 2:
					failed.UpstreamPolicyRefusal = true
				}
				require.False(t, reviewDeliver(e, turn(74+i), failed).Blocked)
			}
			for i := range 5 {
				require.Equal(t, i == 4, reviewDeliver(e, turn(78+i), o).Blocked, "i=%d", i)
			}
		})
	}
}

func TestDistinctBatchesSharingOneFieldRemainIndependent(t *testing.T) {
	c := reviewConfig()
	e := NewEngine(c)
	o := reviewUsage()
	// Same key, same completion timestamps and same lengths. No actual turn
	// appears in both windows, even when one request mentions both axes.
	for i := range 24 {
		a := reviewTurn(i)
		b := reviewTurn(i + 60)
		b.Now = a.Now
		b.SystemSkeletonHash = [16]byte{31}
		b.SessionID = "second"
		b.HasSessionAnchor, b.SessionFromCacheKeyOnly = true, true
		require.False(t, reviewDeliver(e, a, o).Blocked)
		require.False(t, reviewDeliver(e, b, o).Blocked)
	}
	joined := reviewTurn(88)
	joined.SessionID = "second"
	joined.HasSessionAnchor, joined.SessionFromCacheKeyOnly = true, true
	require.Equal(t, "system_skeleton", reviewDeliver(e, joined, o).PipelineAxis)
	fresh := reviewTurn(89)
	fresh.SystemSkeletonHash = [16]byte{}
	fresh.SessionID = "second"
	fresh.HasSessionAnchor, fresh.SessionFromCacheKeyOnly = true, true
	d := reviewDeliver(e, fresh, o)
	require.True(t, d.Blocked)
	require.Equal(t, "static_cache_key", d.PipelineAxis)
}

func TestActualRotationUnitsAndRestoredSlowWindow(t *testing.T) {
	cfg := reviewConfig()
	cfg.ScoreRandomization.Enabled = true
	cfg.ScoreRandomization.Seed = "clock-test"
	cfg.ScoreRandomization.RotationMinutes = 30
	cc := compileConfig(cfg)
	st := virtualPipelineState{}
	epoch := testTime.Truncate(30 * time.Minute)
	threshold := st.evaluate(epoch.UnixNano(), cc).scoreThreshold
	for i := range 1800 {
		require.Equal(t, threshold, st.evaluate(epoch.Add(time.Duration(i)*time.Second).UnixNano(), cc).scoreThreshold)
	}
	cfg.ScoreRandomization.Enabled = false
	e := NewEngine(cfg)
	for i := range 24 {
		in := reviewTurn(i)
		in.Now = testTime.Add(time.Duration(i) * 20 * time.Second)
		require.False(t, reviewDeliver(e, in, reviewUsage()).Blocked)
	}
	at := testTime.Add(461 * time.Second)
	image := e.SnapshotWarm(at)
	restored := NewEngine(cfg)
	counts, quality := restored.RestoreWarm(image, at, true)
	require.Equal(t, "warm", quality)
	require.Equal(t, 1, counts.Pipelines)
	in := reviewTurn(40)
	in.Now = at
	for _, engine := range []*Engine{e, restored} {
		d := reviewDeliver(engine, in, reviewUsage())
		require.True(t, d.Blocked)
		require.Equal(t, 24, d.ScoreExplanation.PipelineScoreDetail.Samples)
	}
	image.Header.PipelineWindow = 0
	_, quality = NewEngine(cfg).RestoreWarm(image, at, false)
	require.Equal(t, "partial", quality)
}

func TestWarmRestoresOnlyIndependentGroupScores(t *testing.T) {
	c := recoveryConfig()
	stamp := testTime
	saved := recoveryFixture(t, NewEngine(c), stamp)
	c.BehaviorMonitorKeyIDs = []string{"24"}
	e := NewEngine(c)
	counts, quality := e.RestoreWarm(saved, stamp, true)
	require.Equal(t, "warm", quality)
	require.Equal(t, 2, counts.Quarantines, "unrelated key edits must not remove independent holds")

	c.BaseRules[signalNames[uaStatelessProfileSignal]] = BaseRule{RuleQuarantine, 35}
	e = NewEngine(c)
	saved = recoveryFixture(t, e, stamp)
	saved.Shards[1].Groups[0].Q.Signals |= 1 << multiSampleSignal
	saved.Shards[1].Groups[0].Q.Score = 80
	counts, _ = e.RestoreWarm(saved, stamp, true)
	require.Equal(t, 1, counts.Quarantines)
	ua, pipe := warmByKind(e, stamp)
	require.Nil(t, ua.Q)
	require.NotNil(t, pipe.Q)
	require.Equal(t, 80, saved.Shards[1].Groups[0].Q.Score, "restore cannot mutate the caller's snapshot")
}

func TestPipelineCapacityValidationDoesNotChangeLegacyPolicy(t *testing.T) {
	for _, attr := range []string{"min_samples", "burst_per_minute"} {
		raw := fmt.Sprintf(`{"pipeline_scoring":{"%s":33}}`, attr)
		c, err := ParseConfigJSON(true, raw)
		require.NoError(t, err)
		require.ErrorContains(t, ValidateConfig(c), attr)
		prev := c.PipelineScoring
		c.BlockThreshold++
		require.NoError(t, ValidateConfigUpdate(prev, c))
		require.Equal(t, prev, NewEngine(c).Config().PipelineScoring)
		c.PipelineScoring.MinSamples, c.PipelineScoring.BurstPerMinute = 32, 32
		require.NoError(t, ValidateConfig(c))
	}
}
