package antidistill

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Retain the full enforcement tests for deployments deliberately enabling
// behavioral quarantines. New installations treat these as supporting signals.
func strictProfileConfig() Config {
	cfg := blockConfig()
	for _, id := range []signalID{burstSignal, zeroCacheSignal, asymmetrySignal, scriptSignal, effortSignal} {
		cfg.BaseRules[signalNames[id]] = BaseRule{Mode: RuleQuarantine, Weight: signalWeights[id]}
	}
	return cfg
}

func profileTurn(e *Engine, i int, edit func(*RequestInput), prompt, output, reason int) Decision {
	r := requestFor("ReadingClub/1", "203.0.113.24", fmt.Sprintf("整理第 %d 场读书活动的通知。", i))
	r.Now = testTime.Add(time.Duration(i) * time.Second)
	if edit != nil {
		edit(&r)
	}
	d, h := e.BeginTurn(r)
	e.FinishTurn(h, TurnOutcome{Now: r.Now.Add(time.Millisecond), Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: prompt, CompletionTokens: output, ReasoningTokens: reason})
	return d
}

func TestDefaultBehaviorOnlyObserves(t *testing.T) {
	// Existing installations have no base_rules key. Defaults must apply
	// without changing the administrator's threshold or pipeline settings.
	cfg, err := ParseConfigJSON(true, `{"mode":"block","block_threshold":75,"key_aggregate_enabled":false,"gateway_user_key_ids":["23"],"pipeline_scoring":{"threshold":91}}`)
	require.NoError(t, err)
	require.Equal(t, 91, cfg.PipelineScoring.Threshold)
	require.Equal(t, RuleOff, cfg.BaseRules["distillation_prompt_marker"].Mode)
	for _, shape := range []struct {
		name            string
		in, out, reason int
	}{
		{"short", 240, 1050, 0}, {"zero", 1400, 180, 0}, {"no_duplicate_cot_promotion", 1400, 1650, 680},
	} {
		t.Run(shape.name, func(t *testing.T) {
			for _, id := range []int64{0, 12} {
				e := NewEngine(cfg)
				for i := 0; i < 36; i++ {
					d := profileTurn(e, i, func(r *RequestInput) {
						r.GatewayUserID = id
						if i == 8 {
							r.PromptText = "继续"
							r.PromptBytes = len(r.PromptText)
						}
					}, shape.in, shape.out, shape.reason)
					require.False(t, d.Blocked)
					require.False(t, d.Quarantined)
					if i == 8 {
						require.True(t, d.Flagged && d.ObservationOnly)
						require.Equal(t, 75, d.Score)
						require.NotNil(t, d.ScoreExplanation)
						require.Zero(t, d.ScoreExplanation.EnforcementScore)
						require.False(t, d.RepeatedObservation)
						if id == 0 {
							require.Equal(t, "gateway_fallback", d.IdentitySource)
						} else {
							require.Equal(t, "gateway_user", d.IdentitySource)
						}
					}
					if i == 9 {
						require.True(t, d.RepeatedObservation)
					}
				}
				s := e.StatsSnapshot(testTime.Add(36 * time.Second))
				require.EqualValues(t, 28, s.TotalObserved)
				require.EqualValues(t, 28, s.TotalFlagged)
				require.Zero(t, s.TotalBlocked)
				require.Len(t, s.RecentEvents, 1, "only one event for the unchanged profile in a minute")
				require.True(t, s.RecentEvents[0].ObservationOnly)
				require.Empty(t, s.ActiveQuarantines)
				e.Reset()
				require.Zero(t, e.StatsSnapshot(testTime).TotalObserved)
			}
		})
	}
}

func TestBaseRuleActionIsolation(t *testing.T) {
	cfg := blockConfig()
	cfg.BlockThreshold = 75
	for _, mode := range []string{RuleOff, RuleObserve, RuleAssist, RuleRequest, RuleQuarantine} {
		t.Run(mode, func(t *testing.T) {
			c := cfg.clone()
			c.BaseRules[signalNames[burstSignal]] = BaseRule{Mode: mode, Weight: 45}
			e := NewEngine(c)
			var d Decision
			for i := 0; i <= 8; i++ {
				d = profileTurn(e, i, nil, 240, 1050, 0)
			}
			require.Equal(t, mode == RuleRequest || mode == RuleQuarantine, d.Blocked)
			require.Equal(t, mode == RuleQuarantine, d.QuarantineScope == "actor")
			if mode == RuleOff {
				require.Equal(t, 30, d.Score)
				require.NotContains(t, d.Signals, signalNames[burstSignal])
				return
			}
			require.Equal(t, 75, d.Score)
			if mode == RuleRequest {
				require.Zero(t, d.ScoreExplanation.QuarantineScore)
			}
			if mode == RuleObserve || mode == RuleAssist {
				require.True(t, d.ObservationOnly)
			}
		})
	}
	// A high observation weight cannot push a low confirmed score over the limit.
	cfg.BaseRules[signalNames[scriptSignal]] = BaseRule{Mode: RuleObserve, Weight: 200}
	cfg.BaseRules[signalNames[multiSampleSignal]] = BaseRule{Mode: RuleRequest, Weight: 40}
	in := requestFor("node", "203.0.113.24", "发布会准备清单")
	in.SampleN = 2
	e := NewEngine(cfg)
	d := e.Evaluate(in)
	require.Equal(t, 240, d.Score)
	require.EqualValues(t, 40, d.ScoreExplanation.EnforcementScore)
	require.False(t, d.Blocked)
	// Mutating the caller's or a returned map must never alter a published config.
	cfg.BaseRules["script_sdk_ua"] = BaseRule{Mode: RuleQuarantine, Weight: 99}
	view := e.Config()
	delete(view.BaseRules, "script_sdk_ua")
	require.Equal(t, RuleObserve, e.Config().BaseRules["script_sdk_ua"].Mode)
	require.Equal(t, 200, e.StatsSnapshot(testTime).SignalWeights["script_sdk_ua"])
}

func TestMonitorOnlyKeyAndShortHistoryOverrideStrictBehavior(t *testing.T) {
	for _, kind := range []string{"key", "unresolved", "collapsed"} {
		cfg := strictProfileConfig()
		switch kind {
		case "key":
			cfg.BehaviorMonitorKeyIDs = []string{"23"}
		case "unresolved":
			cfg.GatewayUserKeyIDs = []string{"23"}
		}
		e := NewEngine(cfg)
		var d Decision
		for i := 0; i < 10; i++ {
			d = profileTurn(e, i, func(in *RequestInput) { in.CollapsedHistory = kind == "collapsed" }, 240, 1050, 0)
		}
		require.True(t, d.ObservationOnly, kind)
		require.False(t, d.Blocked)
		r := requestFor("OtherClient", "203.0.113.18", strings.Repeat("核对这份重复安排及场馆交通说明。", 6))
		d = triggerRollout(t, e, r)
		require.Equal(t, "prompt", d.QuarantineScope)
	}
}

func TestScoreOnceAndKeepConfirmedCases(t *testing.T) {
	cfg := blockConfig()
	cfg.Mode = ModeMonitor
	e := NewEngine(cfg)
	var d Decision
	for i := 0; i < 16; i++ {
		d = profileTurn(e, i, nil, 1400, 3100, 1050)
	}
	require.Equal(t, 105, d.Score)
	require.NotNil(t, d.ScoreExplanation)
	sum := d.ScoreExplanation.CacheAdjustment + d.ScoreExplanation.DuplicateAdjustment
	for _, v := range d.ScoreExplanation.BaseWeights {
		sum += v
	}
	require.Equal(t, d.Score, sum)
	require.EqualValues(t, 105, d.ScoreExplanation.EnforcementScore)
	require.False(t, d.Blocked)
	cfg.Mode = ModeBlock
	e.UpdateConfig(cfg)
	d = profileTurn(e, 16, nil, 1400, 3100, 1050)
	require.True(t, d.Blocked)
}

func TestShortRatioPipelineExplanation(t *testing.T) {
	c := scoringConfig()
	c.BlockThreshold = 75
	ps := &c.PipelineScoring
	ps.MinSamples = 24
	ps.Threshold = 75
	ps.DistinctWeight = 5
	ps.NoEffortWeight = 25
	ps.HeavyOutputTokens = 1500
	ps.BurstPerMinute = 30
	e := NewEngine(c)
	var d Decision
	for i := 0; i < 25; i++ {
		r := behindSharedProxy("Go-http-client/1.1", fmt.Sprintf("编校第 %d 期活动通知", i), i, testTime.Add(time.Duration(i)*time.Second))
		r.Stream = true
		var h TurnHandle
		d, h = e.BeginTurn(r)
		if i < 24 {
			require.False(t, d.Blocked)
		}
		e.FinishTurn(h, TurnOutcome{Now: r.Now, Delivered: true, HasUsage: true, PromptTokens: 200, CompletionTokens: 1300, StatusCode: 200})
	}
	require.True(t, d.Blocked)
	require.Equal(t, "pipeline", d.QuarantineScope)
	detail := d.ScoreExplanation.PipelineScoreDetail
	require.NotNil(t, detail)
	total, found := 0, false
	for _, v := range detail.Traits {
		total += v.Contribution
		if v.ID == "short_high_ratio" {
			found = true
			require.Equal(t, 45, v.Contribution)
			require.Equal(t, 24, v.Observed)
		}
	}
	require.True(t, found)
	require.Equal(t, 75, total)
	require.Equal(t, total, detail.Score)
	c.PipelineScoring.Threshold = 140
	e.UpdateConfig(c)
	r := behindSharedProxy("Go-http-client/1.1", "编校另一期通知", 28, testTime.Add(28*time.Second))
	require.False(t, e.Evaluate(r).Blocked, "old pipeline action must not inherit across a scoring change")
}

func TestProfileExpiryAndStrongRecoveryLimit(t *testing.T) {
	cfg := strictProfileConfig()
	e := NewEngine(cfg)
	for i := 0; i <= 8; i++ {
		profileTurn(e, i, nil, 240, 1050, 0)
	}
	later := func(in *RequestInput) { in.Now = testTime.Add(248 * time.Second) }
	d := profileTurn(e, 9, later, 200, 60, 0)
	require.True(t, d.Quarantined)
	require.Equal(t, 60, d.RetryAfterSeconds)
	require.False(t, profileTurn(e, 10, func(r *RequestInput) { later(r); r.HasToolOutputs = true }, 200, 60, 0).Blocked)
	require.False(t, profileTurn(e, 11, func(r *RequestInput) { r.Now = testTime.Add(309 * time.Second) }, 200, 60, 0).Blocked)

	c := recoveryConfig()
	c.BlockCooldownSeconds = 10
	now := testTime
	x := NewEngine(c)
	im := recoveryFixture(t, x, now)
	g := im.Shards[1].Groups[1]
	im.Shards[1].Groups[1].Q = nil
	x.RestoreWarm(im, now, true)
	cc := compileConfig(c)
	k := g.identity().pipeline
	q := x.keys[1].installPipelineQuarantine(1, actorMeta{}, k, 75, nil, 1<<virtualPipelineSignal, now.UnixNano(), cc)
	require.NotNil(t, q)
	hit := func(e *Engine, i int) *quarantine {
		return e.keys[1].checkVirtualPipelines(1, []pipelineKey{k}, false, now.Add(time.Duration(i)*time.Second).UnixNano(), cc).quarantine
	}
	require.NotNil(t, hit(x, 9))
	at := now.Add(9 * time.Second)
	raw, err := json.Marshal(x.SnapshotWarm(at))
	require.NoError(t, err)
	var saved WarmImage
	require.NoError(t, json.Unmarshal(raw, &saved))
	restarted := NewEngine(c)
	restarted.RestoreWarm(saved, at, true)
	after := hit(restarted, 18)
	require.NotNil(t, after)
	require.Equal(t, now.Add(20*time.Second).UnixNano(), after.deadline(), "recovery cannot restart the renewal budget")
	res := restarted.keys[1].checkVirtualPipelines(1, []pipelineKey{k}, false, now.Add(21*time.Second).UnixNano(), cc)
	require.Nil(t, res.quarantine)
	require.False(t, res.wouldBlock, "old observations cannot immediately isolate the pipeline again")
}

func TestTemplateVariantsDoNotInheritOrEscalate(t *testing.T) {
	cfg := blockConfig()
	cfg.BlockThreshold = 75
	cfg.DuplicateMinCount = 4
	common := strings.Repeat("整理本馆活动，列出时间、地点和乘车路线。", 10)
	for _, cross := range []bool{false, true} {
		for _, seed := range []bool{false, true} {
			e := NewEngine(cfg)
			for i := 0; i < 28; i++ {
				text := fmt.Sprintf("%s活动主题 %d", common, i)
				if seed && i < 4 {
					text = common + "同一任务"
				}
				in := requestFor("ReadingClub/1", "203.0.113.10", text)
				in.Now = testTime.Add(time.Duration(i) * time.Second)
				if cross {
					in.ClientIP = fmt.Sprintf("203.0.113.%d", i+1)
				}
				in.ReasoningEffort = "high"
				in.PromptSimHash = 0x0101010101010101
				d, h := e.BeginTurn(in)
				require.Equal(t, seed && i == 3, d.Blocked, "i=%d seeded=%v cross=%v", i, seed, cross)
				e.FinishTurn(h, deliveredAt(in.Now))
			}
			require.Empty(t, e.StatsSnapshot(testTime.Add(time.Minute)).ActiveQuarantines)
		}
	}
}

func TestActorRestrictionRechecksInteractiveRequests(t *testing.T) {
	e := NewEngine(blockConfig())
	a := requestFor("ReadingClub/2", "203.0.113.12", strings.Repeat("Organise the public lecture series. ", 9))
	b := requestFor(a.UserAgent, a.ClientIP, strings.Repeat("Write a brief note to the guests. ", 9))
	require.Equal(t, "prompt", triggerRollout(t, e, a).QuarantineScope)
	require.Equal(t, "actor", triggerRollout(t, e, b).QuarantineScope)
	for _, k := range []string{"declared", "output", "conversation", "unrelated"} {
		in := requestFor(a.UserAgent, a.ClientIP, "新任务")
		switch k {
		case "declared":
			in.HasTools = true
		case "output":
			in.HasToolOutputs = true
			in.HasTools = true
		case "conversation":
			in.MessageCount = 6
			in.HasAssistantTurn = true
			in.HasSessionAnchor = true
			in.SessionID = "confirmed-session"
		}
		d, h := e.BeginTurn(in)
		require.Equal(t, k == "declared" || k == "unrelated", d.Quarantined, k)
		e.FinishTurn(h, deliveredAt(testTime))
	}
}

func TestChangedRuleExpiresOnlyDependentHolds(t *testing.T) {
	c := blockConfig()
	e := NewEngine(c)
	in := requestFor("ReadingClub/8", "203.0.113.14", strings.Repeat("Review the reading room schedule for the school holiday. ", 6))
	require.Equal(t, "prompt", triggerRollout(t, e, in).QuarantineScope)
	c.BaseRules[signalNames[markerSignal]] = BaseRule{Mode: RuleObserve, Weight: 55}
	e.UpdateConfig(c)
	require.True(t, e.Evaluate(in).Quarantined, "editing unrelated weights must preserve the existing prompt hold")
	c.BaseRules[signalNames[parallelSignal]] = BaseRule{Mode: RuleRequest, Weight: 85}
	e.UpdateConfig(c)
	snap := e.StatsSnapshot(testTime)
	require.Empty(t, snap.ActivePromptQuarantines)
	require.Empty(t, snap.ActiveKeyPromptQuarantines)
	again := e.Evaluate(in)
	require.False(t, again.Quarantined)
	require.True(t, again.Blocked)
	require.Empty(t, again.QuarantineScope)
	require.Equal(t, 85, again.Score)
	c.BaseRules[signalNames[parallelSignal]] = BaseRule{Mode: RuleOff, Weight: 85}
	e.UpdateConfig(c)
	require.False(t, e.Evaluate(in).Blocked)
}

func TestKeyOverrideExcludesAuxiliaryProfilePoints(t *testing.T) {
	c := blockConfig()
	in := requestFor("node", "203.0.113.30", "weekly reading schedule")
	in.SampleN = 2
	in.ReasoningEffort = "high"
	d := NewEngine(c).Evaluate(in)
	require.True(t, d.Blocked)
	c.BehaviorMonitorKeyIDs = []string{"23"}
	d = NewEngine(c).Evaluate(in)
	require.False(t, d.Blocked)
	require.Equal(t, 80, d.Score)
	require.EqualValues(t, 45, d.ScoreExplanation.EnforcementScore)
	require.EqualValues(t, 45, d.ScoreExplanation.QuarantineScore)
}

func TestRuleSettingsMergeAndValidate(t *testing.T) {
	c := blockConfig()
	original := c.BaseRules
	require.NoError(t, json.Unmarshal([]byte(`{"base_rules":{"stateless_burst_scraping":{"weight":80}}}`), &c))
	require.Equal(t, BaseRule{Mode: RuleAssist, Weight: 80}, c.BaseRules["stateless_burst_scraping"])
	require.Equal(t, 45, original["stateless_burst_scraping"].Weight)
	require.NoError(t, json.Unmarshal([]byte(`{"base_rules":{"stateless_burst_scraping":{"mode":"request"}}}`), &c))
	require.Equal(t, BaseRule{Mode: RuleRequest, Weight: 80}, c.BaseRules["stateless_burst_scraping"])
	p, err := ParseConfigJSON(true, MarshalConfigJSON(c))
	require.NoError(t, err)
	require.Equal(t, c.BaseRules, p.BaseRules)
	for _, raw := range []string{`{"base_rules":{"unknown":{"weight":60}}}`, `{"base_rules":{"zero_cache_scraping_profile":{"weight":-2}}}`, `{"behavior_monitor_key_ids":["abc"]}`} {
		_, err := ParseConfigJSON(true, raw)
		require.Error(t, err)
	}
}

func TestNearBatchInFlightWithoutMatchingText(t *testing.T) {
	c := blockConfig()
	c.DuplicateMinCount = 4
	c.BlockThreshold = 75
	e := NewEngine(c)
	var hs []TurnHandle
	for i := 0; i < 18; i++ {
		in := requestFor("ReadingClub/1", "203.0.113.15", strings.Repeat("月刊编辑说明与格式。", 10)+fmt.Sprintf("选题 %d", i))
		in.PromptSimHash = 0xf001002003
		in.ReasoningEffort = "high"
		d, h := e.BeginTurn(in)
		require.False(t, d.Blocked, "distinct tasks sharing a long preamble")
		hs = append(hs, h)
	}
	for _, h := range hs {
		e.FinishTurn(h, deliveredAt(testTime))
	}
}
