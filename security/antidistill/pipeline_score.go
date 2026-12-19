package antidistill

import (
	"encoding/binary"
	"hash/fnv"
	"time"
)

// PipelineScoringConfig scores one virtual pipeline additively: every matching
// trait adds its weight, traits typical of real users subtract, and a pipeline
// at or above the threshold is enforced.
//
// It complements the strict per-axis gates, which only recognise heavy-output
// harvesting. A pipeline is already keyed by API key, model class, endpoint and
// prompt skeleton, so enforcing one never touches requests with a different
// skeleton — which is what makes this safe behind a shared proxy, where the
// client IP identifies every tenant at once and actor-level signals are off.
type PipelineScoringConfig struct {
	Enabled    bool `json:"enabled"`
	MinSamples int  `json:"min_samples"`
	// Threshold is the score at which a pipeline is enforced.
	Threshold int `json:"threshold"`

	// Trait thresholds.
	ZeroCachePercent int `json:"zero_cache_percent"`
	DistinctPercent  int `json:"distinct_percent"`
	NonStreamPercent int `json:"non_stream_percent"`
	CacheHitPercent  int `json:"cache_hit_percent"`
	// Token-shape traits are judged per request; these are the share of a
	// pipeline's requests that must match, so padded or mixed turns cannot
	// move an average across the line.
	BigInSmallOutPercent int `json:"big_in_small_out_percent"`
	SmallInBigOutPercent int `json:"small_in_big_out_percent"`
	HeavyCoTPercent      int `json:"heavy_cot_percent"`
	// A bare SDK caller often states no reasoning effort at all, while a real
	// client always states one. The reverse is not evidence: asking for a high
	// effort is what ordinary demanding work does.
	NoEffortPercent     int `json:"no_effort_percent"`
	SessionPercent      int `json:"session_percent"`
	ThreadSourcePercent int `json:"thread_source_percent"`
	BurstPerMinute      int `json:"burst_per_minute"`
	BigInputTokens      int `json:"big_input_tokens"`
	SmallInputTokens    int `json:"small_input_tokens"`
	SmallOutputTokens   int `json:"small_output_tokens"`
	HeavyOutputTokens   int `json:"heavy_output_tokens"`
	// Heavy reasoning counts only on a small prompt: ordinary high-effort work
	// carries a large context, and harvesting a chain of thought does not.
	HeavyCoTTokens int `json:"heavy_cot_tokens"`

	// Weights. Accusing traits are positive, exonerating traits negative.
	// A session id can be spoofed by any caller, so it discounts less than a
	// thread source, which only the gateway's own resolution can produce.
	ZeroCacheWeight     int `json:"zero_cache_weight"`
	DistinctWeight      int `json:"distinct_weight"`
	BigInSmallOutWeight int `json:"big_in_small_out_weight"`
	SmallInBigOutWeight int `json:"small_in_big_out_weight"`
	BurstWeight         int `json:"burst_weight"`
	HeavyCoTWeight      int `json:"heavy_cot_weight"`
	NoEffortWeight      int `json:"no_effort_weight"`
	NonStreamWeight     int `json:"non_stream_weight"`
	CacheHitWeight      int `json:"cache_hit_weight"`
	SessionWeight       int `json:"session_weight"`
	ThreadSourceWeight  int `json:"thread_source_weight"`
	VetoWeight          int `json:"veto_weight"`
}

// ScoreRandomizationConfig varies the pipeline threshold so a caller cannot
// calibrate its traffic to sit just under a fixed line. The offset is derived
// from the pipeline and a rotating epoch, so it is stable and reproducible
// within one epoch while differing per pipeline and changing between epochs.
type ScoreRandomizationConfig struct {
	Enabled         bool   `json:"enabled"`
	Percent         int    `json:"percent"`
	RotationMinutes int    `json:"rotation_minutes"`
	Seed            string `json:"seed,omitempty"`
}

const (
	DefaultPipelineMinSamples        = 24
	DefaultPipelineScoreThreshold    = 70
	DefaultPipelineZeroCachePercent  = 95
	DefaultPipelineDistinctPercent   = 90
	DefaultPipelineNonStreamPercent  = 80
	DefaultPipelineCacheHitPercent   = 60
	DefaultPipelineSessionPercent    = 50
	DefaultPipelineThreadSourcePct   = 50
	DefaultPipelineBurstPerMinute    = 30
	DefaultPipelineBigInputTokens    = 1500
	DefaultPipelineSmallInputTokens  = 800
	DefaultPipelineShapePercent      = 80
	DefaultPipelineEffortPercent     = 80
	DefaultPipelineSmallOutputTokens = 300
	DefaultPipelineHeavyOutputTokens = 2000
	DefaultPipelineHeavyCoTTokens    = 800

	DefaultPipelineZeroCacheWeight     = 25
	DefaultPipelineDistinctWeight      = 25
	DefaultPipelineBigInSmallOutWeight = 25
	DefaultPipelineSmallInBigOutWeight = 25
	DefaultPipelineBurstWeight         = 20
	DefaultPipelineHeavyCoTWeight      = 20
	DefaultPipelineNoEffortWeight      = 10
	DefaultPipelineNonStreamWeight     = 10
	DefaultPipelineCacheHitWeight      = -25
	DefaultPipelineSessionWeight       = -15
	DefaultPipelineThreadSourceWeight  = -20
	DefaultPipelineVetoWeight          = -20

	DefaultScoreRandomizationPercent  = 15
	DefaultScoreRotationMinutes       = 30
	MaxScoreRandomizationPercent      = 30
	maxPipelineScoreWeight            = 200
	maxPipelineScoreTokenThreshold    = 1 << 20
	defaultPipelineScoringEnabled     = false
	defaultScoreRandomizationEnabled  = false
	pipelineScoreRandomizationVersion = "vp-score-jitter-v1"
)

func DefaultPipelineScoringConfig() PipelineScoringConfig {
	return PipelineScoringConfig{
		Enabled:              defaultPipelineScoringEnabled,
		MinSamples:           DefaultPipelineMinSamples,
		Threshold:            DefaultPipelineScoreThreshold,
		ZeroCachePercent:     DefaultPipelineZeroCachePercent,
		DistinctPercent:      DefaultPipelineDistinctPercent,
		NonStreamPercent:     DefaultPipelineNonStreamPercent,
		CacheHitPercent:      DefaultPipelineCacheHitPercent,
		SessionPercent:       DefaultPipelineSessionPercent,
		ThreadSourcePercent:  DefaultPipelineThreadSourcePct,
		BurstPerMinute:       DefaultPipelineBurstPerMinute,
		BigInputTokens:       DefaultPipelineBigInputTokens,
		SmallInputTokens:     DefaultPipelineSmallInputTokens,
		BigInSmallOutPercent: DefaultPipelineShapePercent,
		SmallInBigOutPercent: DefaultPipelineShapePercent,
		HeavyCoTPercent:      DefaultPipelineShapePercent,
		NoEffortPercent:      DefaultPipelineEffortPercent,
		SmallOutputTokens:    DefaultPipelineSmallOutputTokens,
		HeavyOutputTokens:    DefaultPipelineHeavyOutputTokens,
		HeavyCoTTokens:       DefaultPipelineHeavyCoTTokens,
		ZeroCacheWeight:      DefaultPipelineZeroCacheWeight,
		DistinctWeight:       DefaultPipelineDistinctWeight,
		BigInSmallOutWeight:  DefaultPipelineBigInSmallOutWeight,
		SmallInBigOutWeight:  DefaultPipelineSmallInBigOutWeight,
		BurstWeight:          DefaultPipelineBurstWeight,
		HeavyCoTWeight:       DefaultPipelineHeavyCoTWeight,
		NoEffortWeight:       DefaultPipelineNoEffortWeight,
		NonStreamWeight:      DefaultPipelineNonStreamWeight,
		CacheHitWeight:       DefaultPipelineCacheHitWeight,
		SessionWeight:        DefaultPipelineSessionWeight,
		ThreadSourceWeight:   DefaultPipelineThreadSourceWeight,
		VetoWeight:           DefaultPipelineVetoWeight,
	}
}

func DefaultScoreRandomizationConfig() ScoreRandomizationConfig {
	return ScoreRandomizationConfig{
		Enabled:         defaultScoreRandomizationEnabled,
		Percent:         DefaultScoreRandomizationPercent,
		RotationMinutes: DefaultScoreRotationMinutes,
	}
}

func (p *PipelineScoringConfig) bounds() []intBound {
	return []intBound{
		{"pipeline_scoring.min_samples", &p.MinSamples, 12, 500, DefaultPipelineMinSamples, false},
		{"pipeline_scoring.threshold", &p.Threshold, 10, 500, DefaultPipelineScoreThreshold, false},
		{"pipeline_scoring.zero_cache_percent", &p.ZeroCachePercent, 1, 100, DefaultPipelineZeroCachePercent, false},
		{"pipeline_scoring.distinct_percent", &p.DistinctPercent, 1, 100, DefaultPipelineDistinctPercent, false},
		{"pipeline_scoring.non_stream_percent", &p.NonStreamPercent, 1, 100, DefaultPipelineNonStreamPercent, false},
		{"pipeline_scoring.cache_hit_percent", &p.CacheHitPercent, 1, 100, DefaultPipelineCacheHitPercent, false},
		{"pipeline_scoring.session_percent", &p.SessionPercent, 1, 100, DefaultPipelineSessionPercent, false},
		{"pipeline_scoring.thread_source_percent", &p.ThreadSourcePercent, 1, 100, DefaultPipelineThreadSourcePct, false},
		{"pipeline_scoring.burst_per_minute", &p.BurstPerMinute, 1, 100000, DefaultPipelineBurstPerMinute, false},
		{"pipeline_scoring.big_input_tokens", &p.BigInputTokens, 1, maxPipelineScoreTokenThreshold, DefaultPipelineBigInputTokens, false},
		{"pipeline_scoring.small_input_tokens", &p.SmallInputTokens, 1, maxPipelineScoreTokenThreshold, DefaultPipelineSmallInputTokens, false},
		{"pipeline_scoring.big_in_small_out_percent", &p.BigInSmallOutPercent, 1, 100, DefaultPipelineShapePercent, false},
		{"pipeline_scoring.small_in_big_out_percent", &p.SmallInBigOutPercent, 1, 100, DefaultPipelineShapePercent, false},
		{"pipeline_scoring.heavy_cot_percent", &p.HeavyCoTPercent, 1, 100, DefaultPipelineShapePercent, false},
		{"pipeline_scoring.no_effort_percent", &p.NoEffortPercent, 1, 100, DefaultPipelineEffortPercent, false},
		{"pipeline_scoring.small_output_tokens", &p.SmallOutputTokens, 1, maxPipelineScoreTokenThreshold, DefaultPipelineSmallOutputTokens, false},
		{"pipeline_scoring.heavy_output_tokens", &p.HeavyOutputTokens, 1, maxPipelineScoreTokenThreshold, DefaultPipelineHeavyOutputTokens, false},
		{"pipeline_scoring.heavy_cot_tokens", &p.HeavyCoTTokens, 1, maxPipelineScoreTokenThreshold, DefaultPipelineHeavyCoTTokens, false},
		{"pipeline_scoring.zero_cache_weight", &p.ZeroCacheWeight, 0, maxPipelineScoreWeight, DefaultPipelineZeroCacheWeight, true},
		{"pipeline_scoring.distinct_weight", &p.DistinctWeight, 0, maxPipelineScoreWeight, DefaultPipelineDistinctWeight, true},
		{"pipeline_scoring.big_in_small_out_weight", &p.BigInSmallOutWeight, 0, maxPipelineScoreWeight, DefaultPipelineBigInSmallOutWeight, true},
		{"pipeline_scoring.small_in_big_out_weight", &p.SmallInBigOutWeight, 0, maxPipelineScoreWeight, DefaultPipelineSmallInBigOutWeight, true},
		{"pipeline_scoring.burst_weight", &p.BurstWeight, 0, maxPipelineScoreWeight, DefaultPipelineBurstWeight, true},
		{"pipeline_scoring.heavy_cot_weight", &p.HeavyCoTWeight, 0, maxPipelineScoreWeight, DefaultPipelineHeavyCoTWeight, true},
		{"pipeline_scoring.no_effort_weight", &p.NoEffortWeight, 0, maxPipelineScoreWeight, DefaultPipelineNoEffortWeight, true},
		{"pipeline_scoring.non_stream_weight", &p.NonStreamWeight, 0, maxPipelineScoreWeight, DefaultPipelineNonStreamWeight, true},
		{"pipeline_scoring.cache_hit_weight", &p.CacheHitWeight, -maxPipelineScoreWeight, 0, DefaultPipelineCacheHitWeight, true},
		{"pipeline_scoring.session_weight", &p.SessionWeight, -maxPipelineScoreWeight, 0, DefaultPipelineSessionWeight, true},
		{"pipeline_scoring.thread_source_weight", &p.ThreadSourceWeight, -maxPipelineScoreWeight, 0, DefaultPipelineThreadSourceWeight, true},
		{"pipeline_scoring.veto_weight", &p.VetoWeight, -maxPipelineScoreWeight, 0, DefaultPipelineVetoWeight, true},
	}
}

func (r *ScoreRandomizationConfig) bounds() []intBound {
	return []intBound{
		{"score_randomization.percent", &r.Percent, 0, MaxScoreRandomizationPercent, DefaultScoreRandomizationPercent, true},
		{"score_randomization.rotation_minutes", &r.RotationMinutes, 1, 1440, DefaultScoreRotationMinutes, false},
	}
}

// pipelineScore is the additive breakdown of one pipeline, kept for the shadow
// log and the stats page so an operator can see why a pipeline was enforced.
type pipelineScore struct {
	total     int
	threshold int
	traits    uint16
}

const (
	traitZeroCache uint16 = 1 << iota
	traitDistinct
	traitBigInSmallOut
	traitSmallInBigOut
	traitBurst
	traitHeavyCoT
	traitNoEffort
	traitNonStream
	traitCacheHit
	traitVeto
	traitSession
	traitThreadSource
	traitShortHighRatio
)

// scoreAdditive sums the configured weights over this pipeline's accumulated
// outcomes. Outcome-based traits need a known-cache cohort, so a pipeline that
// has only seen requests with an unknown cache state scores on behaviour alone.
func (st *virtualPipelineState) scoreAdditive(ev pipelineEval, now int64, cfg *compiledConfig) pipelineScore {
	p := cfg.PipelineScoring
	sc := pipelineScore{threshold: st.scoreThreshold(now/int64(time.Second), cfg)}
	add := func(weight int, trait uint16) {
		sc.total += weight
		sc.traits |= trait
	}
	if et := st.eligibleTotal; et > 0 {
		if et >= 5 && st.eligibleZero*100 >= et*p.ZeroCachePercent {
			add(p.ZeroCacheWeight, traitZeroCache)
		}
		if st.eligibleHit*100 >= et*p.CacheHitPercent {
			add(p.CacheHitWeight, traitCacheHit)
		}
	}
	if ev.n > 0 && ev.distinct*100 >= ev.n*p.DistinctPercent {
		add(p.DistinctWeight, traitDistinct)
	}
	if ev.burst60 >= p.BurstPerMinute {
		add(p.BurstWeight, traitBurst)
	}
	if kn := int64(st.knownCount); kn > 0 {
		if int64(st.knownNonStreamCnt)*100 >= kn*int64(p.NonStreamPercent) {
			add(p.NonStreamWeight, traitNonStream)
		}
		if int64(st.knownNoEffortCnt)*100 >= kn*int64(p.NoEffortPercent) {
			add(p.NoEffortWeight, traitNoEffort)
		}
	}
	// Token shapes are counted per request, never averaged: a harvester could
	// otherwise pad a pipeline with empty or oversized turns to move the mean.
	if n := ev.n; n > 0 {
		if st.bigInSmallOutCnt*100 >= n*p.BigInSmallOutPercent {
			add(p.BigInSmallOutWeight, traitBigInSmallOut)
		}
		if st.smallInBigOutCnt*100 >= n*p.SmallInBigOutPercent {
			add(p.SmallInBigOutWeight, traitSmallInBigOut)
		}
		if st.heavyCoTCnt*100 >= n*p.HeavyCoTPercent {
			add(p.HeavyCoTWeight, traitHeavyCoT)
		}
		// A2: Short-input high-output-ratio extraction (e.g. 284 -> 1833 tokens)
		// below CacheEligibleMinTokens where zero_cache cannot fire. Excluded on
		// bare_turn so normal short chats are never penalized.
		if st.key.kind != axisBareTurn && st.eligibleTotal < 5 &&
			st.shortHighRatioCnt*100 >= n*shortRatioPercent && ev.distinct*100 >= n*90 {
			add(shortRatioWeight, traitShortHighRatio)
		}
	}
	if st.hasWrapperVeto() || st.mixedVeto {
		add(p.VetoWeight, traitVeto)
	}
	// Conversation anchors are counted over every outcome: whether a request
	// belongs to a real thread does not depend on its cache state.
	if n := ev.n; n > 0 {
		if st.sessionCnt*100 >= n*p.SessionPercent {
			add(p.SessionWeight, traitSession)
		}
		if st.threadSourceCnt*100 >= n*p.ThreadSourcePercent {
			add(p.ThreadSourceWeight, traitThreadSource)
		}
	}
	return sc
}

// scoreThreshold applies the deterministic per-pipeline jitter.
func (st *virtualPipelineState) scoreThreshold(unixSeconds int64, cfg *compiledConfig) int {
	base := cfg.PipelineScoring.Threshold
	r := cfg.ScoreRandomization
	if !r.Enabled || r.Percent <= 0 || base <= 0 {
		return base
	}
	epoch := unixSeconds / int64(max(1, r.RotationMinutes)*60)
	h := fnv.New64a()
	_, _ = h.Write([]byte(pipelineScoreRandomizationVersion))
	_, _ = h.Write([]byte(r.Seed))
	_, _ = h.Write(st.key.id[:])
	var scratch [16]byte
	binary.LittleEndian.PutUint64(scratch[0:8], st.key.context)
	binary.LittleEndian.PutUint64(scratch[8:16], uint64(epoch))
	_, _ = h.Write(scratch[:])
	// Map the digest to a symmetric offset in [-percent, +percent].
	span := 2*r.Percent + 1
	offsetPct := int(h.Sum64()%uint64(span)) - r.Percent
	threshold := base + base*offsetPct/100
	return max(1, threshold)
}

// PipelineScoreTrait describes the observed count and the test used in this
// evaluation. Percent rows use observed / denominator; count rows use observed.
type PipelineScoreTrait struct {
	ID                 string `json:"id"`
	Observed           int    `json:"observed"`
	Denominator        int    `json:"denominator"`
	Required           int    `json:"required"`
	Unit               string `json:"unit"`
	Known              bool   `json:"known"`
	Matched            bool   `json:"matched"`
	Weight             int    `json:"weight"`
	Contribution       int    `json:"contribution"`
	MinInputTokens     int    `json:"min_input_tokens,omitempty"`
	MaxInputTokens     int    `json:"max_input_tokens,omitempty"`
	MinOutputTokens    int    `json:"min_output_tokens,omitempty"`
	MaxOutputTokens    int    `json:"max_output_tokens,omitempty"`
	MinReasoningTokens int    `json:"min_reasoning_tokens,omitempty"`
}

const (
	shortRatioInput   = 800
	shortRatioOutput  = 1000
	shortRatioPercent = 75
	shortRatioWeight  = 45
)

type PipelineScoreDetail struct {
	MinSamples         int                    `json:"min_samples"`
	ScoringEnabled     bool                   `json:"scoring_enabled"`
	AxisAllowsAdditive bool                   `json:"axis_allows_additive"`
	Score              int                    `json:"score"`
	Threshold          int                    `json:"threshold"`
	Samples            int                    `json:"samples"`
	StrictReady        bool                   `json:"strict_ready"`
	AdditiveReady      bool                   `json:"additive_ready"`
	MixedVeto          bool                   `json:"mixed_veto"`
	Traits             [13]PipelineScoreTrait `json:"traits"`
}

func (d *PipelineScoreDetail) clone() *PipelineScoreDetail {
	if d == nil {
		return nil
	}
	snapshot := *d
	return &snapshot
}

// Capture only the counters needed after releasing the shard lock. The
// larger JSON representation is built only for an actual block or a returned
// top candidate; ordinary allowed turns do not allocate trait objects.
type pipelineScoreObservation struct {
	heavyEligible                                             int
	eval                                                      pipelineEval
	axis                                                      pipelineAxis
	eligibleZero, eligibleHit, eligibleTotal                  int
	knownCount, knownNonStreamCnt, knownNoEffortCnt           int
	bigInSmallOutCnt, smallInBigOutCnt, heavyCoTCnt           int
	sessionCnt, threadSourceCnt, vetoCount, shortHighRatioCnt int
}

func (st *virtualPipelineState) scoreObservation(ev pipelineEval) pipelineScoreObservation {
	return pipelineScoreObservation{
		eval: ev, axis: st.key.kind, heavyEligible: st.heavyEligible,
		eligibleZero: st.eligibleZero, eligibleHit: st.eligibleHit, eligibleTotal: st.eligibleTotal,
		knownCount: st.knownCount, knownNonStreamCnt: st.knownNonStreamCnt, knownNoEffortCnt: st.knownNoEffortCnt,
		bigInSmallOutCnt: st.bigInSmallOutCnt, smallInBigOutCnt: st.smallInBigOutCnt, heavyCoTCnt: st.heavyCoTCnt,
		sessionCnt: st.sessionCnt, threadSourceCnt: st.threadSourceCnt, vetoCount: st.vetoCount, shortHighRatioCnt: st.shortHighRatioCnt,
	}
}

func (st pipelineScoreObservation) detail(cfg *compiledConfig) *PipelineScoreDetail {
	ev := st.eval
	p := cfg.PipelineScoring
	trait := func(id string, bit uint16, observed, denominator, required, weight int, unit string, known bool) PipelineScoreTrait {
		t := PipelineScoreTrait{ID: id, Observed: observed, Denominator: denominator, Required: required, Weight: weight, Unit: unit, Known: known, Matched: ev.scoreTraits&bit != 0}
		if t.Matched {
			t.Contribution = weight
		}
		return t
	}
	// evaluateStrict does not scan distinct prompts or bursts before 12 samples.
	scanned := ev.n >= 12
	d := &PipelineScoreDetail{Score: ev.score, Threshold: ev.scoreThreshold, Samples: ev.n, StrictReady: ev.strictReady, AdditiveReady: ev.additiveReady, MinSamples: p.MinSamples, ScoringEnabled: p.Enabled, AxisAllowsAdditive: st.axis.allowsAdditiveEnforcement(), MixedVeto: ev.mixedVeto}
	d.Traits = [13]PipelineScoreTrait{
		trait("zero_cache", traitZeroCache, st.eligibleZero, st.eligibleTotal, p.ZeroCachePercent, p.ZeroCacheWeight, "percent", st.eligibleTotal > 0),
		trait("distinct", traitDistinct, ev.distinct, ev.n, p.DistinctPercent, p.DistinctWeight, "percent", scanned),
		trait("big_in_small_out", traitBigInSmallOut, st.bigInSmallOutCnt, ev.n, p.BigInSmallOutPercent, p.BigInSmallOutWeight, "percent", ev.n > 0),
		trait("small_in_big_out", traitSmallInBigOut, st.smallInBigOutCnt, ev.n, p.SmallInBigOutPercent, p.SmallInBigOutWeight, "percent", ev.n > 0),
		trait("burst", traitBurst, ev.burst60, 0, p.BurstPerMinute, p.BurstWeight, "count", scanned),
		trait("heavy_cot", traitHeavyCoT, st.heavyCoTCnt, ev.n, p.HeavyCoTPercent, p.HeavyCoTWeight, "percent", ev.n > 0),
		trait("non_stream", traitNonStream, st.knownNonStreamCnt, st.knownCount, p.NonStreamPercent, p.NonStreamWeight, "percent", st.knownCount > 0),
		trait("no_effort", traitNoEffort, st.knownNoEffortCnt, st.knownCount, p.NoEffortPercent, p.NoEffortWeight, "percent", st.knownCount > 0),
		trait("cache_hit", traitCacheHit, st.eligibleHit, st.eligibleTotal, p.CacheHitPercent, p.CacheHitWeight, "percent", st.eligibleTotal > 0),
		trait("session", traitSession, st.sessionCnt, ev.n, p.SessionPercent, p.SessionWeight, "percent", ev.n > 0),
		trait("thread_source", traitThreadSource, st.threadSourceCnt, ev.n, p.ThreadSourcePercent, p.ThreadSourceWeight, "percent", ev.n > 0),
		trait("veto", traitVeto, st.vetoCount, 0, 1, p.VetoWeight, "count", ev.n > 0 || ev.mixedVeto),
		trait("short_high_ratio", traitShortHighRatio, st.shortHighRatioCnt, ev.n, shortRatioPercent, shortRatioWeight, "percent", st.axis != axisBareTurn && scanned && st.eligibleTotal < 5 && ev.distinct*100 >= 90*ev.n),
	}
	d.Traits[12].MaxInputTokens = shortRatioInput
	d.Traits[12].MinOutputTokens = shortRatioOutput
	d.Traits[0].MinInputTokens = cfg.CacheEligibleMinTokens
	d.Traits[8].MinInputTokens = cfg.CacheEligibleMinTokens
	d.Traits[2].MinInputTokens = p.BigInputTokens
	d.Traits[2].MaxOutputTokens = p.SmallOutputTokens
	d.Traits[3].MaxInputTokens = p.SmallInputTokens
	d.Traits[3].MinOutputTokens = p.HeavyOutputTokens
	d.Traits[5].MaxInputTokens = p.SmallInputTokens
	d.Traits[5].MinReasoningTokens = p.HeavyCoTTokens
	return d
}
