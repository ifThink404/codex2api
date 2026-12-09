package antidistill

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func buildPhase2Sys(tag string) ([16]byte, uint64, uint32, uint32) {
	var sb SkeletonBuilder
	sb.Init()
	sb.WriteFieldTag("s")
	_, _ = sb.Write([]byte(strings.Repeat("You are a structured data extraction engine for "+tag+". Output JSON only. ", 32)))
	h, sim, bytes, toks, _, _ := sb.Finalize()
	return h, sim, bytes, toks
}

func TestPhase2ModuleA1LargeOutputZeroCache(t *testing.T) {
	cfg := blockConfig()
	cfg.ActorQuarantineEnabled = false
	cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
	cfg.PipelineScoring.Enabled = true
	cfg.PipelineScoring.MinSamples = 18
	cfg.PipelineScoring.Threshold = 65
	cfg.PipelineScoring.SmallInputTokens = 800
	cfg.PipelineScoring.HeavyOutputTokens = 1500
	e := NewEngine(cfg)

	sh, ssim, sb, st := buildPhase2Sys("a1-13k-14k")
	ts := testTime
	for i := range 20 {
		in := RequestInput{
			Now:                ts.Add(time.Duration(i*3) * time.Second),
			APIKeyID:           1,
			ClientIP:           "10.1.0.1",
			Model:              "gpt-6-astra",
			Endpoint:           "/v1/responses",
			MessageCount:       1,
			PromptText:         fmt.Sprintf("Extract structured table #%02d", i),
			PromptHash:         fmt.Sprintf("a1-hash-%02d", i),
			PromptBytes:        40,
			SystemPromptHash:   fmt.Sprintf("a1-sys-%02d", i),
			SystemSkeletonHash: sh,
			SystemSimHash:      ssim,
			SystemStableBytes:  sb,
			SystemStableTokens: st,
		}
		_, h := e.BeginTurn(in)
		// 13.8k -> 14.1k zero-cache distillation (previously stuck at 60/65)
		e.FinishTurn(h, TurnOutcome{
			Now:              in.Now,
			Delivered:        true,
			HasUsage:         true,
			StatusCode:       200,
			PromptTokens:     13881,
			CachedTokens:     0,
			CompletionTokens: 14180,
			ReasoningTokens:  58,
		})
	}
	stats := e.StatsSnapshot(ts.Add(70 * time.Second))
	require.NotZero(t, stats.VirtualPipelines.ActiveQuarantines, "A1: 13.8k->14.1k zero-cache distillation must cross threshold and quarantine")
}

func TestPhase2ModuleA2ShortInputHighOutputRatio(t *testing.T) {
	cfg := blockConfig()
	cfg.ActorQuarantineEnabled = false
	cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
	cfg.PipelineScoring.Enabled = true
	cfg.PipelineScoring.MinSamples = 18
	cfg.PipelineScoring.Threshold = 65
	cfg.PipelineScoring.SmallInputTokens = 800
	cfg.PipelineScoring.HeavyOutputTokens = 1500
	e := NewEngine(cfg)

	sh, ssim, sb, st := buildPhase2Sys("a2-short-high-ratio")
	ts := testTime
	for i := range 20 {
		in := RequestInput{
			Now:                ts.Add(time.Duration(i*3) * time.Second),
			APIKeyID:           7,
			ClientIP:           "10.1.0.2",
			Model:              "gpt-6.2-sol",
			Endpoint:           "/v1/responses",
			MessageCount:       1,
			PromptText:         fmt.Sprintf("Write long essay #%02d", i),
			PromptHash:         fmt.Sprintf("a2-hash-%02d", i),
			PromptBytes:        32,
			SystemPromptHash:   fmt.Sprintf("a2-sys-%02d", i),
			SystemSkeletonHash: sh,
			SystemSimHash:      ssim,
			SystemStableBytes:  sb,
			SystemStableTokens: st,
		}
		_, h := e.BeginTurn(in)
		// 284 -> 1833 (below 1024 eligible floor, 6.5x ratio)
		e.FinishTurn(h, TurnOutcome{
			Now:              in.Now,
			Delivered:        true,
			HasUsage:         true,
			StatusCode:       200,
			PromptTokens:     284,
			CachedTokens:     0,
			CompletionTokens: 1833,
			ReasoningTokens:  66,
		})
	}
	stats := e.StatsSnapshot(ts.Add(70 * time.Second))
	require.NotZero(t, stats.VirtualPipelines.ActiveQuarantines, "A2: 284->1833 short-input high-output ratio on system_skeleton must quarantine")
}

func TestPhase2ModuleA3SlowPersistent15MinWindow(t *testing.T) {
	cfg := blockConfig()
	cfg.ActorQuarantineEnabled = false
	cfg.WindowSeconds = 300
	cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
	cfg.PipelineScoring.Enabled = true
	cfg.PipelineScoring.MinSamples = 18
	cfg.PipelineScoring.Threshold = 65
	e := NewEngine(cfg)

	sh, ssim, sb, st := buildPhase2Sys("a3-slow-3rpm")
	ts := testTime
	// 20 turns spaced 25 seconds apart (~2.4 RPM, spans 500s > old 300s window, < new 900s window)
	for i := range 20 {
		in := RequestInput{
			Now:                ts.Add(time.Duration(i*25) * time.Second),
			APIKeyID:           7,
			ClientIP:           "10.1.0.3",
			Model:              "gpt-6.2-sol",
			Endpoint:           "/v1/responses",
			MessageCount:       1,
			PromptText:         fmt.Sprintf("Slow paced distill #%02d", i),
			PromptHash:         fmt.Sprintf("a3-hash-%02d", i),
			PromptBytes:        36,
			SystemPromptHash:   fmt.Sprintf("a3-sys-%02d", i),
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
			PromptTokens:     3959,
			CachedTokens:     0,
			CompletionTokens: 118,
			ReasoningTokens:  4,
		})
	}
	stats := e.StatsSnapshot(ts.Add(510 * time.Second))
	require.NotZero(t, stats.VirtualPipelines.ActiveQuarantines, "A3: 2.4 RPM slow distiller over 500s must accumulate >=18 samples and quarantine")
}

func TestPhase2ModuleA4SmallSampleZeroCacheFloor(t *testing.T) {
	cfg := blockConfig()
	cfg.PipelineScoring.Enabled = true
	cfg.PipelineScoring.MinSamples = 12
	cfg.PipelineScoring.Threshold = 65
	e := NewEngine(cfg)

	sh, ssim, sb, st := buildPhase2Sys("a4-elig-floor")
	ts := testTime
	// 12 turns: 10 short (non-eligible) + only 2 eligible zero-cache -> must NOT trigger traitZeroCache
	for i := range 12 {
		pTok := 200
		if i < 2 {
			pTok = 1500
		}
		in := RequestInput{
			Now:                ts.Add(time.Duration(i*2) * time.Second),
			APIKeyID:           1,
			ClientIP:           "10.1.0.4",
			Model:              "gpt-6.2-sol",
			Endpoint:           "/v1/responses",
			MessageCount:       1,
			PromptText:         fmt.Sprintf("Short chat #%02d", i),
			PromptHash:         fmt.Sprintf("a4-hash-%02d", i),
			PromptBytes:        24,
			SystemPromptHash:   fmt.Sprintf("a4-sys-%02d", i),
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
			PromptTokens:     pTok,
			CachedTokens:     0,
			CompletionTokens: 100,
		})
	}
	stats := e.StatsSnapshot(ts.Add(30 * time.Second))
	for _, c := range stats.VirtualPipelines.TopCandidates {
		if c.Axis == "system_skeleton" && c.PipelineScoreDetail != nil {
			require.Less(t, c.PipelineScoreDetail.Score, 65, "A4: elig=2 must not receive +35 zero_cache bonus")
		}
	}
}

func TestPhase2ModuleB1EmpiricalToolsTrust(t *testing.T) {
	cfg := blockConfig()
	cfg.GatewayUserKeyIDs = []string{"1"}
	e := NewEngine(cfg)

	// 1. Fake tools + Cursor UA with ZERO tool outputs and ZERO cache hits -> NOT trusted!
	fakeIn := RequestInput{
		Now:           testTime,
		APIKeyID:      1,
		GatewayUserID: 501,
		ClientIP:      "10.2.0.1",
		UserAgent:     "cursor/1.0",
		Model:         "gpt-6.2-sol",
		Endpoint:      "/v1/responses",
		MessageCount:  1,
		HasTools:      true,
		PromptText:    "Fake tools distillation probe",
		PromptHash:    "b1-fake-1",
		PromptBytes:   40,
	}
	dFake, _ := e.BeginTurn(fakeIn)
	require.False(t, dFake.Trusted, "B1: declarative HasTools + interactive UA without positive evidence must NOT be trusted")

	// 2. Real IDE user with HasToolOutputs -> immediately trusted, and subsequent HasTools turns remain trusted!
	realToolOut := RequestInput{
		Now:            testTime,
		APIKeyID:       1,
		GatewayUserID:  502,
		ClientIP:       "10.2.0.2",
		UserAgent:      "cursor/1.0",
		Model:          "gpt-6.2-sol",
		Endpoint:       "/v1/responses",
		MessageCount:   3,
		HasTools:       true,
		HasToolOutputs: true,
		PromptText:     "Real tool output turn",
		PromptHash:     "b1-real-1",
		PromptBytes:    40,
	}
	dReal1, hReal1 := e.BeginTurn(realToolOut)
	require.True(t, dReal1.Trusted, "B1: real HasToolOutputs must be trusted")
	e.FinishTurn(hReal1, TurnOutcome{Now: testTime.Add(time.Second), Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 4000, CachedTokens: 3200, CompletionTokens: 300})

	realFollowup := RequestInput{
		Now:           testTime.Add(5 * time.Second),
		APIKeyID:      1,
		GatewayUserID: 502,
		ClientIP:      "10.2.0.2",
		UserAgent:     "cursor/1.0",
		Model:         "gpt-6.2-sol",
		Endpoint:      "/v1/responses",
		MessageCount:  1,
		HasTools:      true,
		PromptText:    "Next turn from proven IDE user",
		PromptHash:    "b1-real-2",
		PromptBytes:   40,
	}
	dReal2, _ := e.BeginTurn(realFollowup)
	require.True(t, dReal2.Trusted, "B1: actor with prior HasToolOutputs / cache hits must be promoted to trusted on HasTools turns")
}

func TestPhase2ModuleB4ProportionalCodeFenceVeto(t *testing.T) {
	cfg := blockConfig()
	cfg.ActorQuarantineEnabled = false
	cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
	cfg.PipelineScoring.Enabled = true
	cfg.PipelineScoring.MinSamples = 18
	cfg.PipelineScoring.Threshold = 65
	e := NewEngine(cfg)

	var wb SkeletonBuilder
	wb.Init()
	wb.WriteFieldTag("u")
	_, _ = wb.Write([]byte(strings.Repeat("Analyze this item and output JSON: ", 12)))
	wh, _, _, _, _, _ := wb.Finalize()

	ts := testTime
	// 19 non-vetoed wrapper turns + 1 single code-fence vetoed turn (1/20 = 5% < 25%) -> must NOT revoke/exempt
	for i := range 20 {
		var vetoMask uint8
		if i == 19 {
			vetoMask = WrapperVetoCodeFence
		}
		in := RequestInput{
			Now:                 ts.Add(time.Duration(i*2) * time.Second),
			APIKeyID:            1,
			ClientIP:            "10.3.0.1",
			Model:               "gpt-6.2-sol",
			Endpoint:            "/v1/responses",
			MessageCount:        1,
			PromptText:          fmt.Sprintf("Item #%02d", i),
			PromptHash:          fmt.Sprintf("b4-hash-%02d", i),
			PromptBytes:         40,
			UserWrapperHash:     wh,
			UserWrapperEligible: true,
			UserWrapperVetoMask: vetoMask,
		}
		_, h := e.BeginTurn(in)
		e.FinishTurn(h, TurnOutcome{
			Now:              in.Now,
			Delivered:        true,
			HasUsage:         true,
			StatusCode:       200,
			PromptTokens:     2000,
			CachedTokens:     0,
			CompletionTokens: 2500,
			ReasoningTokens:  900,
		})
	}
	stats := e.StatsSnapshot(ts.Add(50 * time.Second))
	require.NotZero(t, stats.VirtualPipelines.ActiveQuarantines, "B4: single code-fence turn (5%) must NOT collapse wrapper quarantine")
}

func TestPhase2ModuleCActorBehavioralCatchAllAndProtection(t *testing.T) {
	cfg := blockConfig()
	cfg.GatewayUserKeyIDs = []string{"1"}
	cfg.ActorQuarantineEnabled = false
	e := NewEngine(cfg)

	ts := testTime
	// 1. Distiller spoofing HasTools + bare_turn (no system prompt) with 16 zero-cache heavy-output turns
	var lastDec Decision
	for i := range 17 {
		in := RequestInput{
			Now:           ts.Add(time.Duration(i*3) * time.Second),
			APIKeyID:      1,
			GatewayUserID: 701,
			ClientIP:      "10.4.0.1",
			UserAgent:     "cursor/1.0",
			Model:         "gpt-6.2-sol",
			Endpoint:      "/v1/responses",
			MessageCount:  1,
			HasTools:      true, // spoofed tools, never produces tool outputs
			PromptText:    fmt.Sprintf("Unique bare distill question #%02d", i),
			PromptHash:    fmt.Sprintf("c-distill-%02d", i),
			PromptBytes:   45,
		}
		dec, h := e.BeginTurn(in)
		lastDec = dec
		e.FinishTurn(h, TurnOutcome{
			Now:              in.Now,
			Delivered:        true,
			HasUsage:         true,
			StatusCode:       200,
			PromptTokens:     1800,
			CachedTokens:     0,
			CompletionTokens: 2200,
			ReasoningTokens:  900,
		})
	}
	require.GreaterOrEqual(t, lastDec.Score, cfg.BlockThreshold, "Module C: zero-cache heavy-output distiller spoofing HasTools must be flagged by actor catch-all")

	// 2. Normal high-cache user (50% cache hits) must NOT be flagged
	var normalDec Decision
	for i := range 17 {
		in := RequestInput{
			Now:           ts.Add(time.Duration(i*3) * time.Second),
			APIKeyID:      1,
			GatewayUserID: 702,
			ClientIP:      "10.4.0.2",
			UserAgent:     "cursor/1.0",
			Model:         "gpt-6.2-sol",
			Endpoint:      "/v1/responses",
			MessageCount:  1,
			HasTools:      true,
			PromptText:    fmt.Sprintf("Normal coding prompt #%02d", i),
			PromptHash:    fmt.Sprintf("c-normal-%02d", i),
			PromptBytes:   45,
		}
		dec, h := e.BeginTurn(in)
		normalDec = dec
		cached := 0
		if i%2 == 0 {
			cached = 1500
		}
		e.FinishTurn(h, TurnOutcome{
			Now:              in.Now,
			Delivered:        true,
			HasUsage:         true,
			StatusCode:       200,
			PromptTokens:     1800,
			CachedTokens:     cached,
			CompletionTokens: 2200,
			ReasoningTokens:  900,
		})
	}
	require.False(t, normalDec.Flagged, "Module C: normal high-cache user must be protected")
}
