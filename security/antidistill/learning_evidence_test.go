package antidistill

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLearningReadinessTransitions(t *testing.T) {
	cfg := scoringConfig()
	cfg.Mode, cfg.VirtualPipelineMode = ModeMonitor, VirtualPipelineModeShadow
	engine := NewEngine(cfg)
	var transitions []ShadowEvent
	engine.SetShadowObserver(func(event ShadowEvent) {
		if event.ReadyTransition {
			transitions = append(transitions, event)
		}
	})
	var last Decision
	for i := 0; i < 32; i++ {
		at := testTime.Add(time.Duration(i) * time.Second)
		input := behindSharedProxy("Review Service", fmt.Sprintf("Record number %d, please summarize the findings.", i), i, at)
		last, h := engine.BeginTurn(input)
		require.False(t, last.Blocked)
		engine.FinishTurn(h, TurnOutcome{Now: at, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 2218, CompletionTokens: 92})
		engine.FinishTurn(h, TurnOutcome{Now: at, Delivered: true, HasUsage: true})
	}
	probe := behindSharedProxy("Review Service", "Review a final archive item", 33, testTime.Add(33*time.Second))
	last, _ = engine.BeginTurn(probe)
	s := engine.StatsSnapshot(probe.Now)
	require.EqualValues(t, 32, s.LearningStages["metered_delivered_turns"])
	require.EqualValues(t, 32, s.LearningStages["eligible_pipeline_turns"])
	require.EqualValues(t, 32, s.LearningStages["group_observations_written"])
	require.EqualValues(t, 1, s.LearningStages["ready_transitions"])
	require.EqualValues(t, 0, s.TotalBlocked)
	require.True(t, last.PipelineReady)
	require.Len(t, transitions, 1)
	require.Equal(t, transitions[0].GroupID, last.GroupID)
	require.Equal(t, transitions[0].PolicyID, last.PolicyID)
	require.NotEmpty(t, transitions[0].CorrelationID)
	require.NotEqual(t, transitions[0].CorrelationID, last.CorrelationID)
	s = engine.StatsSnapshot(probe.Now.Add(time.Hour))
	require.EqualValues(t, 32, s.LearningStages["group_observations_expired"])
	for i := range 32 {
		at := probe.Now.Add(2*time.Hour + time.Duration(i)*time.Second)
		in := behindSharedProxy("Review Service", fmt.Sprintf("Fresh record number %d", i), i, at)
		_, h := engine.BeginTurn(in)
		engine.FinishTurn(h, TurnOutcome{Now: at, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 2218, CompletionTokens: 92})
	}
	res := engine.StatsSnapshot(probe.Now.Add(2*time.Hour + 32*time.Second))
	require.EqualValues(t, 2, res.LearningStages["ready_transitions"])
}

func TestLearningScoreExplanationAtDecision(t *testing.T) {
	cfg := blockConfig()
	cfg.BlockThreshold = 70
	engine := NewEngine(cfg)
	in := requestFor("e1a-minimal-footprint", "203.0.113.55", "ordinary audit entry")
	d, _ := engine.BeginTurn(in)
	require.True(t, d.Blocked)
	require.Equal(t, "request", d.ScoreExplanation.Source)
	require.Equal(t, d.Score, d.ScoreExplanation.BaseScore+d.ScoreExplanation.DuplicateAdjustment+d.ScoreExplanation.CacheAdjustment)
	next, _ := engine.BeginTurn(in)
	require.Equal(t, "inherited", next.ScoreExplanation.Source)
	require.Equal(t, d.Score, next.ScoreExplanation.InheritedScore)
	require.Zero(t, next.ScoreExplanation.ThresholdFloorAdjustment)
	cfg.BlockThreshold = 85
	engine.UpdateConfig(cfg)
	fresh, _ := engine.BeginTurn(in)
	require.False(t, fresh.Blocked, "a previous decision must not be raised to the new threshold")
	require.False(t, fresh.Quarantined)
	require.Equal(t, 70, fresh.Score)
	require.Equal(t, 85, fresh.Threshold)
	history := engine.StatsSnapshot(in.Now)
	require.Equal(t, 70, history.RecentEvents[1].Threshold)
	require.Equal(t, 70, history.TopFlaggedActors[0].LastThreshold, "past evidence retains the original threshold")
}

func TestIndependentLongDocumentFingerprint(t *testing.T) {
	in := RequestInput{Model: "docs", PromptText: "excerpt", PromptBytes: 42000, UserWrapperOversize: true, UserWrapperMiddleDigest: [12]byte{5, 7}}
	c := compileConfig(DefaultConfig())
	p := preparedRequest{prompt: fingerprintPrompt(in, in.PromptBytes, false, c)}
	p.populateVirtualPipelines(in)
	require.Zero(t, p.vpMiddleDigest, "an incomplete input without a full digest cannot supply distinct-content evidence")
	in.PromptHash = strings.Repeat("a", 24)
	p.prompt = fingerprintPrompt(in, in.PromptBytes, false, c)
	p.populateVirtualPipelines(in)
	require.Equal(t, p.prompt.digest, p.vpMiddleDigest)
	in.UserWrapperOversize = false
	p.populateVirtualPipelines(in)
	require.Equal(t, promptDigest(in.UserWrapperMiddleDigest), p.vpMiddleDigest)
}

// Enable explicitly in a full checkout. The Git revision and path selection
// are frozen to the pre-fix audit. Only counts leave this local exercise.
func TestHistoricalDocumentFingerprintCorpus(t *testing.T) {
	if os.Getenv("CODEX_ANTIDISTILL_DOCUMENT_CORPUS") != "1" {
		t.Skip("set CODEX_ANTIDISTILL_DOCUMENT_CORPUS=1 in a full Git checkout")
	}
	const rev = "d8611a12"
	paths := strings.Fields("README.md README.zh-CN.md api/README.md api/docs/IMPLEMENTATION.md api/docs/errors.md docs/README.md docs/API.md docs/ARCHITECTURE.md docs/CONFIGURATION.md docs/CONTRIBUTING.md docs/DEPLOYMENT.md docs/MODEL_PRICING.md docs/TROUBLESHOOTING.md docs/performance-monitoring.md docs/request-processing-performance.md")
	cmd := exec.Command("git", "rev-parse", "--show-toplevel")
	rawRoot, err := cmd.Output()
	require.NoError(t, err)
	root := strings.TrimSpace(string(rawRoot))
	git := func(args ...string) ([]byte, error) {
		return exec.Command("git", append([]string{"-C", root}, args...)...).Output()
	}
	source := map[string]bool{}
	groups := [2]map[promptDigest]bool{{}, {}}
	counts := [2]int{}
	cfg := compileConfig(DefaultConfig())
	for _, path := range paths {
		history, err := git("log", "--first-parent", "--format=%H", "-32", rev, "--", path)
		require.NoError(t, err)
		for _, commit := range append([]string{rev}, strings.Fields(string(history))...) {
			object, err := git("rev-parse", "--verify", commit+":"+path)
			if err != nil {
				continue
			}
			id := strings.TrimSpace(string(object))
			if source[id] {
				continue
			}
			source[id] = true
			raw, err := git("cat-file", "blob", id)
			require.NoError(t, err)
			var w WrapperBuilder
			w.Init()
			_, err = w.Write(raw)
			require.NoError(t, err)
			wrapper := w.Finalize()
			sum := sha256.Sum256(raw)
			in := RequestInput{Model: "offline-document-corpus", PromptHash: hex.EncodeToString(sum[:]), PromptBytes: len(raw), UserWrapperOversize: wrapper.Oversize, UserWrapperMiddleDigest: wrapper.MiddleDigest}
			p := preparedRequest{prompt: fingerprintPrompt(in, len(raw), false, cfg)}
			p.populateVirtualPipelines(in)
			kind := 0
			if wrapper.Oversize {
				kind = 1
			}
			groups[kind][p.vpMiddleDigest] = true
			counts[kind]++
		}
	}
	require.Equal(t, [2]int{50, 113}, counts)
	require.Len(t, groups[0], 50)
	require.Len(t, groups[1], 113)
}

func TestCurrentTurnProtectionAtFirstAndInheritedLookup(t *testing.T) {
	cfg := scoringConfig()
	cfg.BlockThreshold = 75
	e := NewEngine(cfg)
	// Hand-built request metadata isolates the lookup policy. The proxy test
	// separately verifies that ordinary long documents reach the same path.
	input := func(i int) RequestInput {
		at := testTime.Add(time.Duration(i) * time.Second)
		in := behindSharedProxy("Go-http-client/1.1", fmt.Sprintf("Document review %d", i), i, at)
		in.SystemSkeletonHash = [16]byte{}
		in.SystemStableBytes = 0
		in.UserWrapperOversize = true
		in.UserWrapperPrefixHash = [16]byte{11, 8}
		return in
	}
	for i := range 24 {
		in := input(i)
		d, h := e.BeginTurn(in)
		require.False(t, d.Blocked)
		e.FinishTurn(h, TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 3200, CompletionTokens: 2400, ReasoningTokens: 900})
	}
	for _, i := range []int{25, 27} {
		in := input(i)
		in.UserWrapperVetoMask = WrapperVetoDiff
		d, h := e.BeginTurn(in)
		require.False(t, d.Blocked)
		require.NotEmpty(t, h.ActorKey)
		if i == 25 {
			n := input(26)
			decision, _ := e.BeginTurn(n)
			require.True(t, decision.Blocked)
			require.False(t, decision.Quarantined)
			require.Equal(t, "wrapper_prefix", decision.PipelineAxis)
		}
	}
	source := input(28)
	d, _ := e.BeginTurn(source)
	require.True(t, d.Quarantined)
	require.Positive(t, e.LearningStages()["protected_group_lookups"])
}

func TestLearningHistoryAndObserverLossHaveDifferentUnits(t *testing.T) {
	engine := NewEngine(scoringConfig())
	shard := &engine.keys[0]
	cfg := engine.cfg.Load()
	at := testTime.UnixNano()
	shard.mu.Lock()
	k := shard.ensureKeyLocked(7, at)
	key := func(i int) pipelineKey {
		var id [16]byte
		id[0] = byte(i + 1)
		id[1] = byte((i + 1) >> 8)
		return pipelineKey{context: 1, kind: axisStaticCacheKey, id: id}
	}
	o := pipelineOutcome{middleHash: 3, prompt: 1700, cached: 1700, flags: makePipelineFlags(bucketEligible, false, false, true, false, false, false, false, false, false, false)}
	for i := 0; i < maxPipelineOutcomes+1; i++ {
		shard.recordPipelineOutcomeLocked(k, key(0), "unit", "/v1/responses", 0, 0, 0, o, at, cfg)
	}
	for i := 1; i <= maxKeyPipelines; i++ {
		shard.recordPipelineOutcomeLocked(k, key(i), "unit", "/v1/responses", 0, 0, 0, o, at, cfg)
	}
	shard.mu.Unlock()
	counts := engine.LearningStages()
	require.EqualValues(t, 1, counts["groups_evicted"])
	require.EqualValues(t, maxPipelineOutcomes, counts["group_observations_evicted"])
	require.EqualValues(t, 1, counts["group_observations_overwritten"])
	require.Zero(t, counts["shadow_messages_rate_limited"])
	lim := &engine.shadows
	require.True(t, lim.allow(1, "same group", at))
	require.False(t, lim.allow(1, "same group", at))
	for i := 1; i < shadowRateLimitPerMin; i++ {
		require.True(t, lim.allow(1, fmt.Sprint(i), at))
	}
	require.False(t, lim.allow(1, "next group", at))
	counts = engine.LearningStages()
	require.EqualValues(t, 1, counts["shadow_messages_deduplicated"])
	require.EqualValues(t, 1, counts["shadow_messages_rate_limited"])
	require.EqualValues(t, 1, counts["groups_evicted"])
}

func TestPairUsesSharedTurnButSeparateEngineHistories(t *testing.T) {
	cfg := scoringConfig()
	baseline := NewLegacyEvidenceEngine(cfg)
	repaired := NewEngine(cfg)
	in := behindSharedProxy("Go-http-client/1.1", "Report review about the neighbouring garden.", 1, testTime)
	d, _, c, _ := baseline.BeginEvidencePair(in, repaired)
	require.Equal(t, d.CorrelationID, c.CorrelationID)
	require.Equal(t, d.PolicyID, c.PolicyID)
	require.NotEqual(t, baseline.learningIDs.instance, repaired.learningIDs.instance)
}
