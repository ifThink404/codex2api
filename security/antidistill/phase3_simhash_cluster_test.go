package antidistill

import (
	"fmt"
	"math/bits"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func buildSysPromptSkeleton(text string) ([16]byte, uint64, uint32, uint32) {
	var sb SkeletonBuilder
	sb.Init()
	sb.WriteFieldTag("s")
	_, _ = sb.Write([]byte(text))
	h, sim, bytes, toks, _, _ := sb.Finalize()
	return h, sim, bytes, toks
}

func TestPhase3SystemSimHashNearNeighborClustering(t *testing.T) {
	basePrompt := "You are an automated benchmark evaluation assistant for graduate mathematics, theoretical physics, " +
		"organic chemistry, molecular biology, and distributed systems engineering reasoning tasks. " +
		"Read each problem statement carefully, identify all boundary conditions, assumptions, and implicit constraints, " +
		"then construct a rigorous step-by-step derivation showing every algebraic transformation and numerical check. " +
		"Whenever multiple solution strategies exist, compare their asymptotic complexity, numerical stability, and " +
		"edge-case behavior before selecting the most reliable method. Verify dimensional consistency for physical " +
		"quantities, check conservation laws, validate units across intermediate equations, and confirm that final " +
		"expressions simplify cleanly without rounding artifacts. Do not include conversational filler, greetings, " +
		"apologies, or meta-commentary about your reasoning process. Format the final output strictly as a single " +
		"valid JSON object containing the keys derivation, verification, confidence, and final_answer with exact " +
		"precision. Ensure every string value is properly escaped and adheres to the schema specification."

	t.Run("20 turns with random word/number insertions cluster into one pipeline and block", func(t *testing.T) {
		cfg := blockConfig()
		cfg.GatewayUserKeyIDs = []string{"1"}
		cfg.ActorQuarantineEnabled = false
		cfg.BurstMinRequests = 100
		cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
		cfg.PipelineScoring.Enabled = true
		cfg.PipelineScoring.MinSamples = 18
		cfg.PipelineScoring.Threshold = 65
		e := NewEngine(cfg)

		words := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet",
			"kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango"}

		ts := testTime
		var firstHash [16]byte
		var firstSim uint64
		for i := range 20 {
			// Insert unique short word/number at word boundary so SystemSkeletonHash differs every turn
			insert := fmt.Sprintf(" batch #%d %s ", 101+i, words[i])
			pos := strings.IndexByte(basePrompt[(i*47)%(len(basePrompt)-40):], ' ') + (i*47)%(len(basePrompt)-40)
			mutated := basePrompt[:pos] + insert + basePrompt[pos:]
			sh, ssim, sb, st := buildSysPromptSkeleton(mutated)
			if i == 0 {
				firstHash = sh
				firstSim = ssim
			} else {
				require.NotEqual(t, firstHash, sh, "mutated prompt should produce distinct exact SystemSkeletonHash")
				_ = firstSim
			}

			in := RequestInput{
				Now:                ts.Add(time.Duration(i*15) * time.Second),
				APIKeyID:           1,
				GatewayUserID:      801,
				ClientIP:           "10.5.0.1",
				Model:              "gpt-6.2-sol",
				Endpoint:           "/v1/responses",
				MessageCount:       1,
				PromptText:         fmt.Sprintf("Solve problem #%02d", i),
				PromptHash:         fmt.Sprintf("p3-hash-%02d", i),
				PromptBytes:        32,
				SystemPromptHash:   fmt.Sprintf("p3-sys-%02d", i),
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
				PromptTokens:     3000,
				CachedTokens:     0,
				CompletionTokens: 100,
				ReasoningTokens:  10,
			})
		}

		stats := e.StatsSnapshot(ts.Add(310 * time.Second))
		require.NotZero(t, stats.VirtualPipelines.ActiveQuarantines, "20 word-mutated system prompts must cluster into one pipeline and quarantine")

		// Next mutated turn must be blocked by the clustered pipeline
		mutatedProbe := basePrompt[:100] + " batch #999 zulu " + basePrompt[100:]
		sh, ssim, sb, st := buildSysPromptSkeleton(mutatedProbe)
		probe := RequestInput{
			Now:                ts.Add(315 * time.Second),
			APIKeyID:           1,
			GatewayUserID:      801,
			ClientIP:           "10.5.0.1",
			Model:              "gpt-6.2-sol",
			Endpoint:           "/v1/responses",
			MessageCount:       1,
			PromptText:         "Solve problem #99",
			PromptHash:         "p3-hash-99",
			PromptBytes:        32,
			SystemPromptHash:   "p3-sys-99",
			SystemSkeletonHash: sh,
			SystemSimHash:      ssim,
			SystemStableBytes:  sb,
			SystemStableTokens: st,
		}
		dec, _ := e.BeginTurn(probe)
		require.True(t, dec.Blocked, "mutated probe turn must be blocked by clustered pipeline")
	})

	t.Run("distinct 1 KiB system prompts (translation vs code review) never merge", func(t *testing.T) {
		transPrompt := strings.Repeat(
			"You are a professional literary translator specializing in classical French and Japanese novels. "+
				"Preserve poetic cadence, cultural idioms, and emotional nuance while rendering natural modern English prose. ",
			5,
		)
		reviewPrompt := strings.Repeat(
			"You are a principal distributed systems security auditor reviewing Go kernel networking patches. "+
				"Identify memory races, lock-order inversions, integer overflows, and socket buffer leaks with exact line citations. ",
			5,
		)
		_, sim1, _, _ := buildSysPromptSkeleton(transPrompt)
		_, sim2, _, _ := buildSysPromptSkeleton(reviewPrompt)
		require.Greater(t, bits.OnesCount64(sim1^sim2), 3, "unrelated 1 KiB prompts must have Hamming distance > 3")
	})

	t.Run("two different GatewayUserIDs with identical system prompt never merge across users", func(t *testing.T) {
		cfg := blockConfig()
		cfg.GatewayUserKeyIDs = []string{"1"}
		cfg.ActorQuarantineEnabled = false
		cfg.BurstMinRequests = 100
		cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
		cfg.PipelineScoring.Enabled = true
		cfg.PipelineScoring.MinSamples = 18
		cfg.PipelineScoring.Threshold = 65
		e := NewEngine(cfg)

		sh, ssim, sb, st := buildSysPromptSkeleton(basePrompt)
		ts := testTime
		// Each user sends 10 turns (below min_samples=18 individually, 20 combined if wrongly merged)
		for i := range 10 {
			for _, uid := range []int64{901, 902} {
				in := RequestInput{
					Now:                ts.Add(time.Duration(i*15) * time.Second),
					APIKeyID:           1,
					GatewayUserID:      uid,
					ClientIP:           "10.5.0.2",
					Model:              "gpt-6.2-sol",
					Endpoint:           "/v1/responses",
					MessageCount:       1,
					PromptText:         fmt.Sprintf("User %d turn #%02d", uid, i),
					PromptHash:         fmt.Sprintf("p3-u%d-%02d", uid, i),
					PromptBytes:        32,
					SystemPromptHash:   "p3-shared-sys",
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
					CachedTokens:     0,
					CompletionTokens: 2200,
					ReasoningTokens:  900,
				})
			}
		}
		stats := e.StatsSnapshot(ts.Add(30 * time.Second))
		require.Zero(t, stats.VirtualPipelines.ActiveQuarantines, "two different GatewayUserIDs must never merge pipelines")
	})
}
