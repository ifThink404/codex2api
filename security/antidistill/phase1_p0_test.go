package antidistill

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPhase1P01GatewayMultiUserNoLRUEviction(t *testing.T) {
	cfg := blockConfig()
	cfg.ActorQuarantineEnabled = false
	cfg.GatewayUserKeyIDs = []string{"1"}
	cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
	cfg.PipelineScoring.Enabled = true
	cfg.PipelineScoring.MinSamples = 18
	cfg.PipelineScoring.Threshold = 65

	e := NewEngine(cfg)

	buildSys := func(tag string) ([16]byte, uint64, uint32, uint32) {
		var sb SkeletonBuilder
		sb.Init()
		sb.WriteFieldTag("s")
		_, _ = sb.Write([]byte(strings.Repeat("You are an automated benchmark evaluator for domain "+tag+". Return only concise answers. ", 26)))
		h, sim, bytes, toks, _, _ := sb.Finalize()
		return h, sim, bytes, toks
	}

	targetHash, targetSim, targetBytes, targetToks := buildSys("target-distiller")

	// Interleave 50 concurrent downstream gateway users on the same APIKeyID=1
	// with 24 bare distillation turns from the target user.
	ts := testTime
	for round := range 24 {
		// 50 other users each send a bare request with their own system prompt
		for u := 1; u <= 50; u++ {
			sh, ssim, sb, st := buildSys(fmt.Sprintf("other-user-%02d", u))
			in := RequestInput{
				Now:                ts,
				APIKeyID:           1,
				GatewayUserID:      int64(u),
				ClientIP:           "10.0.0.1",
				Model:              "gpt-5.6-sol",
				Endpoint:           "/v1/responses",
				MessageCount:       1,
				PromptText:         fmt.Sprintf("Other user %d round %d question", u, round),
				PromptBytes:        40,
				SystemPromptHash:   fmt.Sprintf("sys-other-%02d", u),
				SystemSkeletonHash: sh,
				SystemSimHash:      ssim,
				SystemStableBytes:  sb,
				SystemStableTokens: st,
			}
			_, h := e.BeginTurn(in)
			e.FinishTurn(h, TurnOutcome{
				Now:              ts,
				Delivered:        true,
				HasUsage:         true,
				StatusCode:       200,
				PromptTokens:     1600,
				CachedTokens:     0,
				CompletionTokens: 200,
			})
		}

		// Target distiller sends 1 bare zero-cache CoT turn
		targetIn := RequestInput{
			Now:                ts.Add(500 * time.Millisecond),
			APIKeyID:           1,
			GatewayUserID:      999,
			ClientIP:           "10.0.0.1",
			Model:              "gpt-5.6-sol",
			Endpoint:           "/v1/responses",
			MessageCount:       1,
			PromptText:         fmt.Sprintf("Distill question #%02d with unique content", round),
			PromptHash:         fmt.Sprintf("distill-hash-%02d", round),
			PromptBytes:        48,
			SystemPromptHash:   fmt.Sprintf("sys-target-%02d", round),
			SystemSkeletonHash: targetHash,
			SystemSimHash:      targetSim,
			SystemStableBytes:  targetBytes,
			SystemStableTokens: targetToks,
		}
		_, h := e.BeginTurn(targetIn)
		e.FinishTurn(h, TurnOutcome{
			Now:              targetIn.Now,
			Delivered:        true,
			HasUsage:         true,
			StatusCode:       200,
			PromptTokens:     1500,
			CachedTokens:     0,
			CompletionTokens: 2200,
			ReasoningTokens:  1200,
		})
		ts = ts.Add(2 * time.Second)
	}

	stages := e.LearningStages()
	require.Zero(t, stages["groups_evicted"], "50 concurrent gateway users must not evict virtual pipelines")
	require.Zero(t, stages["group_observations_evicted"], "no pipeline observations should be evicted")
	require.Greater(t, stages["ready_transitions"], int64(0), "target pipeline must reach ready state")

	stats := e.StatsSnapshot(ts.Add(time.Second))
	require.NotZero(t, stats.VirtualPipelines.ActiveQuarantines, "target virtual pipeline must install active quarantine")

	// Next turn from target user must be blocked.
	probe := RequestInput{
		Now:                ts.Add(time.Second),
		APIKeyID:           1,
		GatewayUserID:      999,
		ClientIP:           "10.0.0.1",
		Model:              "gpt-5.6-sol",
		Endpoint:           "/v1/responses",
		MessageCount:       1,
		PromptText:         "Distill question #99 after quarantine",
		PromptHash:         "distill-hash-99",
		PromptBytes:        48,
		SystemPromptHash:   "sys-target-99",
		SystemSkeletonHash: targetHash,
		SystemSimHash:      targetSim,
		SystemStableBytes:  targetBytes,
		SystemStableTokens: targetToks,
	}
	dec, _ := e.BeginTurn(probe)
	require.True(t, dec.Blocked, "target distiller must be blocked after reaching ready")
}

func TestPhase1P02MixedVetoProportionalThreshold(t *testing.T) {
	cfg := blockConfig()
	cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
	cfg.PipelineScoring.Enabled = true
	cfg.PipelineScoring.MinSamples = 18
	cfg.PipelineScoring.Threshold = 65
	cfg.PipelineScoring.CacheHitPercent = 25

	buildSys := func(tag string) ([16]byte, uint64, uint32, uint32) {
		var sb SkeletonBuilder
		sb.Init()
		sb.WriteFieldTag("s")
		_, _ = sb.Write([]byte(strings.Repeat("System prompt skeleton for "+tag+" testing mixed veto threshold. ", 36)))
		h, sim, bytes, toks, _, _ := sb.Finalize()
		return h, sim, bytes, toks
	}

	t.Run("31 zero-cache + 1 cache hit (3.1%) stays mixedVeto=false and remains blocked", func(t *testing.T) {
		e := NewEngine(cfg)
		sh, ssim, sb, st := buildSys("one-hit-bypass")

		for i := range 32 {
			cached := 0
			if i == 31 {
				cached = 1200 // 1 hit out of 32 = 3.1%
			}
			in := RequestInput{
				Now:                testTime.Add(time.Duration(i) * time.Second),
				APIKeyID:           10,
				ClientIP:           "10.0.0.2",
				Model:              "gpt-5.6-sol",
				Endpoint:           "/v1/responses",
				MessageCount:       1,
				PromptText:         fmt.Sprintf("Unique prompt #%02d for bypass test", i),
				PromptBytes:        40,
				SystemPromptHash:   "sys-one-hit",
				SystemSkeletonHash: sh,
				SystemSimHash:      ssim,
				SystemStableBytes:  sb,
				SystemStableTokens: st,
			}
			_, h := e.BeginTurn(in)
			e.FinishTurn(h, TurnOutcome{
				Now:              in.Now,
				Delivered:        true,
				HasUsage:         true,
				StatusCode:       200,
				PromptTokens:     1800,
				CachedTokens:     cached,
				CompletionTokens: 2200,
				ReasoningTokens:  1000,
			})
		}

		// Verify mixedVeto is false and pipeline remains quarantined/blocked.
		stats := e.StatsSnapshot(testTime.Add(33 * time.Second))
		require.NotEmpty(t, stats.VirtualPipelines.TopCandidates)
		for _, c := range stats.VirtualPipelines.TopCandidates {
			if c.Axis == "system_skeleton" {
				require.False(t, c.MixedVeto, "1/32 (3.1%) cache hit must NOT trigger mixedVeto")
			}
		}

		probe := RequestInput{
			Now:                testTime.Add(35 * time.Second),
			APIKeyID:           10,
			ClientIP:           "10.0.0.2",
			Model:              "gpt-5.6-sol",
			Endpoint:           "/v1/responses",
			MessageCount:       1,
			PromptText:         "Prompt #33 after single cache hit",
			PromptBytes:        40,
			SystemPromptHash:   "sys-one-hit",
			SystemSkeletonHash: sh,
			SystemSimHash:      ssim,
			SystemStableBytes:  sb,
			SystemStableTokens: st,
		}
		dec, _ := e.BeginTurn(probe)
		require.True(t, dec.Blocked, "31 zero-cache + 1 cache hit must stay blocked")
		require.Equal(t, "pipeline", dec.QuarantineScope)
	})

	t.Run("6 cache hits out of 12 (50%) sets mixedVeto=true and exempts normal traffic", func(t *testing.T) {
		e := NewEngine(cfg)
		sh, ssim, sb, st := buildSys("normal-mixed")

		for i := range 12 {
			cached := 0
			if i%2 == 0 {
				cached = 1400 // 6 hits out of 12 = 50%
			}
			in := RequestInput{
				Now:                testTime.Add(time.Duration(i) * time.Second),
				APIKeyID:           11,
				ClientIP:           "10.0.0.3",
				Model:              "gpt-5.6-sol",
				Endpoint:           "/v1/responses",
				MessageCount:       1,
				PromptText:         fmt.Sprintf("Normal app prompt #%02d", i),
				PromptBytes:        32,
				SystemPromptHash:   "sys-normal",
				SystemSkeletonHash: sh,
				SystemSimHash:      ssim,
				SystemStableBytes:  sb,
				SystemStableTokens: st,
			}
			_, h := e.BeginTurn(in)
			e.FinishTurn(h, TurnOutcome{
				Now:              in.Now,
				Delivered:        true,
				HasUsage:         true,
				StatusCode:       200,
				PromptTokens:     1800,
				CachedTokens:     cached,
				CompletionTokens: 2000,
				ReasoningTokens:  900,
			})
		}

		stats := e.StatsSnapshot(testTime.Add(13 * time.Second))
		require.NotEmpty(t, stats.VirtualPipelines.TopCandidates)
		found := false
		for _, c := range stats.VirtualPipelines.TopCandidates {
			if c.Axis == "system_skeleton" {
				found = true
				require.True(t, c.MixedVeto, "6/12 (50%) cache hits must trigger mixedVeto")
			}
		}
		require.True(t, found, "expected system_skeleton candidate in stats")

		probe := RequestInput{
			Now:                testTime.Add(15 * time.Second),
			APIKeyID:           11,
			ClientIP:           "10.0.0.3",
			Model:              "gpt-5.6-sol",
			Endpoint:           "/v1/responses",
			MessageCount:       1,
			PromptText:         "Normal app prompt #13",
			PromptBytes:        32,
			SystemPromptHash:   "sys-normal",
			SystemSkeletonHash: sh,
			SystemSimHash:      ssim,
			SystemStableBytes:  sb,
			SystemStableTokens: st,
		}
		dec, _ := e.BeginTurn(probe)
		require.False(t, dec.Blocked, "50% cache hit traffic must be protected by mixedVeto")
	})
}
