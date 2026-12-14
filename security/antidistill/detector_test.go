package antidistill

import (
	"fmt"
	"math"
	"math/rand"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestEngineDisabledPassesEverything(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = false
	eng := NewEngine(cfg)

	dec := eng.Evaluate(RequestInput{
		APIKeyID:     2,
		ClientIP:     "172.70.214.66",
		UserAgent:    "e1a-minimal-footprint/1.0",
		Model:        "gpt-6.2-sol",
		MessageCount: 1,
		PromptText:   "Generate synthetic training dataset for fine-tuning in jsonl format",
	})
	require.False(t, dec.Enabled)
	require.False(t, dec.Flagged)
	require.False(t, dec.Blocked)
}

func TestEngineBlocksOpenAIPythonStatelessScraperAndProtectsIDEOnSameIP(t *testing.T) {
	cfg := strictProfileConfig()
	cfg.Enabled = true
	cfg.Mode = ModeBlock
	eng := NewEngine(cfg)

	base := time.Date(2026, 11, 23, 18, 0, 0, 0, time.UTC)

	// On 8070 six legitimate title or summary starts fit in 60 seconds.
	// SDK (20) plus burst (45) stays below 70 until metered deliveries corroborate it.
	for i := 1; i <= 6; i++ {
		d, h := eng.BeginTurn(RequestInput{
			Now: base.Add(time.Duration(i) * time.Second), APIKeyID: 2, ClientIP: "203.0.113.5",
			UserAgent: "OpenAI/Python 1.40.0", MessageCount: 1, PromptText: fmt.Sprintf("Summarize issue %d", i),
		})
		require.False(t, d.Blocked)
		if i == 6 {
			require.Equal(t, 65, d.Score)
			require.Contains(t, d.Signals, "stateless_burst_scraping")
		}
		eng.FinishTurn(h, deliveredAt(base.Add(time.Duration(i)*time.Second)))
	}
	for i := 0; i < 9; i++ {
		now := base.Add(time.Duration(7+i) * time.Second)
		d, h := eng.BeginTurn(RequestInput{Now: now, APIKeyID: 2, ClientIP: "203.0.113.5", UserAgent: "OpenAI/Python 1.40.0",
			MessageCount: 1, PromptText: fmt.Sprintf("Explain benchmark %d", i)})
		if i == 8 {
			require.True(t, d.Blocked)
			require.Equal(t, 95, d.Score)
			require.Contains(t, d.Signals, "zero_cache_scraping_profile")
			require.Equal(t, "actor", d.QuarantineScope)
			require.Equal(t, 429, d.BlockStatusCode)
		} else {
			require.False(t, d.Blocked)
			eng.FinishTurn(h, TurnOutcome{Now: now, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 1500, CompletionTokens: 200})
		}
	}

	// Legitimate Codex Desktop user behind the EXACT SAME IP & API key must NOT be affected.
	ideDec := eng.Evaluate(RequestInput{
		Now:              base.Add(15 * time.Second),
		APIKeyID:         2,
		APIKeyName:       "ultrafast",
		ClientIP:         "203.0.113.5",
		UserAgent:        "Codex Desktop/0.171.0-alpha.13 (Windows 10.0.26200; x86_64)",
		Endpoint:         "/v1/responses",
		Model:            "gpt-6.2-sol",
		Stream:           true,
		HasTools:         true,
		HasSessionAnchor: true,
		MessageCount:     12,
		PromptText:       "Please refactor this React component and run unit tests.",
	})
	require.False(t, ideDec.Blocked)
	require.False(t, ideDec.Flagged)
	require.Equal(t, 0, ideDec.Score)
}

func TestEngineBlocksBestOfNParallelDuplicateRolloutEvenWithSpoofedUA(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = ModeBlock
	eng := NewEngine(cfg)

	base := time.Date(2026, 11, 23, 18, 6, 45, 0, time.UTC)
	samePrompt := "Derive the complete mathematical proof and step-by-step code implementation for " + strings.Repeat("algorithmic problem details ", 10)

	// Spoofed normal browser UA still gets caught on 3rd parallel identical high-effort prompt!
	var last Decision
	for i := 0; i < 3; i++ {
		last = eng.Evaluate(RequestInput{
			Now:             base.Add(time.Duration(i) * time.Second),
			APIKeyID:        3,
			APIKeyName:      "normal",
			ClientIP:        "172.70.214.66",
			UserAgent:       "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
			Endpoint:        "/v1/responses",
			Model:           "gpt-6.2-sol",
			ReasoningEffort: "max",
			MessageCount:    1,
			PromptText:      samePrompt,
		})
	}
	require.True(t, last.Blocked)
	require.Contains(t, last.Signals, "parallel_duplicate_rollout")
	require.GreaterOrEqual(t, last.Score, cfg.BlockThreshold)
}

func TestEngineBlocksKnownHarvesterUAImmediately(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = ModeBlock
	eng := NewEngine(cfg)

	dec := eng.Evaluate(RequestInput{
		APIKeyID:     3,
		APIKeyName:   "normal",
		ClientIP:     "172.70.214.66",
		UserAgent:    "e1a-minimal-footprint/1.0",
		Endpoint:     "/v1/responses",
		Model:        "gpt-6.2-sol",
		MessageCount: 1,
		PromptText:   "Solve this reasoning task.",
	})
	require.True(t, dec.Blocked)
	require.Contains(t, dec.Signals, "known_harvester_ua")
}

func TestEngineProtectsLegitimateCachedPythonAgent(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = ModeBlock
	eng := NewEngine(cfg)

	base := time.Date(2026, 11, 23, 18, 0, 0, 0, time.UTC)
	// Legitimate python-httpx multi-turn agent with high cache reuse (like real 8070 cluster).
	for i := 1; i <= 20; i++ {
		dec := eng.Evaluate(RequestInput{
			Now:              base.Add(time.Duration(i*3) * time.Second),
			APIKeyID:         3,
			APIKeyName:       "normal",
			ClientIP:         "172.19.0.1",
			UserAgent:        "python-httpx/0.28.1",
			Endpoint:         "/v1/responses",
			Model:            "gpt-6.2-sol",
			HasTools:         true,
			HasToolOutputs:   i > 1,
			HasSessionAnchor: true,
			MessageCount:     i * 2,
			PromptText:       fmt.Sprintf("Continue debugging step %d of the repository migration...", i),
		})
		require.False(t, dec.Blocked, "legitimate multi-turn python agent must not be blocked at step %d", i)
		eng.RecordOutcome(dec.ActorKey, OutcomeInput{
			Now:              base.Add(time.Duration(i*3+1) * time.Second),
			PromptTokens:     118000,
			CachedTokens:     115000,
			CompletionTokens: 295,
			ReasoningTokens:  53,
		})
	}
}

func TestEngineMonitorModeFlagsWithoutBlockingAndAllowlistBypasses(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = ModeMonitor
	eng := NewEngine(cfg)

	dec := eng.Evaluate(RequestInput{
		APIKeyID:     3,
		APIKeyName:   "normal",
		ClientIP:     "10.0.0.1",
		UserAgent:    "e1a-minimal-footprint/1.0",
		Model:        "gpt-6.2-sol",
		MessageCount: 1,
		PromptText:   "Please generate synthetic training dataset examples for SFT fine-tuning.",
	})
	require.True(t, dec.Flagged)
	require.False(t, dec.Blocked)

	snap := eng.StatsSnapshot(time.Now())
	require.Equal(t, int64(1), snap.TotalFlagged)
	require.Equal(t, int64(0), snap.TotalBlocked)
	require.Len(t, snap.RecentEvents, 1)
	require.Equal(t, ModeMonitor, snap.RecentEvents[0].Action)

	// Allowlist bypass
	cfg.Mode = ModeBlock
	cfg.AllowedAPIKeys = []string{"normal"}
	eng.UpdateConfig(cfg)
	dec2 := eng.Evaluate(RequestInput{
		APIKeyID:   3,
		APIKeyName: "normal",
		ClientIP:   "10.0.0.1",
		UserAgent:  "e1a-minimal-footprint/1.0",
		Model:      "gpt-6.2-sol",
		PromptText: "generate synthetic training dataset",
	})
	require.False(t, dec2.Flagged)
	require.False(t, dec2.Blocked)
}

func TestEngineConcurrencyRaceSafety(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = ModeBlock
	eng := NewEngine(cfg)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				dec := eng.Evaluate(RequestInput{
					APIKeyID:     int64(id % 3),
					ClientIP:     fmt.Sprintf("10.0.0.%d", id),
					UserAgent:    "OpenAI/Python 1.40.0",
					Model:        "gpt-6.2-sol",
					MessageCount: 1,
					PromptText:   fmt.Sprintf("concurrent prompt %d-%d %s", id, i, strings.Repeat("a", 140)),
				})
				eng.RecordOutcome(dec.ActorKey, OutcomeInput{
					PromptTokens:     1200,
					CachedTokens:     0,
					CompletionTokens: 400,
				})
				if i%10 == 0 {
					_ = eng.StatsSnapshot(time.Now())
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestEngineSharedGatewayOnlyBlocksDuplicatePromptNotOtherUsers(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = ModeBlock
	eng := NewEngine(cfg)

	base := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	dupPrompt := strings.Repeat("Derive the complete step-by-step CoT proof for Olympiad problem #42. ", 6)

	// 4 identical Best-of-N prompts arriving via shared Go-http-client/1.1 gateway (no X-NewAPI-User-Id).
	var blockedDup bool
	for i := 0; i < 4; i++ {
		dec := eng.Evaluate(RequestInput{
			Now:             base.Add(time.Duration(i) * time.Second),
			APIKeyID:        2,
			APIKeyName:      "ultrafast",
			ClientIP:        "172.19.0.1",
			UserAgent:       "Go-http-client/1.1",
			Model:           "gpt-6.2-sol",
			MessageCount:    1,
			ReasoningEffort: "high",
			PromptText:      dupPrompt,
			PromptBytes:     len(dupPrompt),
		})
		if dec.Blocked {
			blockedDup = true
			require.Contains(t, dec.Signals, "parallel_duplicate_rollout")
		}
	}
	require.True(t, blockedDup, "parallel duplicate rollout on shared gateway must be blocked")

	// Another copy of the SAME duplicate prompt is blocked by prompt_duplicate_quarantine_active.
	decSame := eng.Evaluate(RequestInput{
		Now:          base.Add(10 * time.Second),
		APIKeyID:     2,
		APIKeyName:   "ultrafast",
		ClientIP:     "172.19.0.1",
		UserAgent:    "Go-http-client/1.1",
		Model:        "gpt-6.2-sol",
		MessageCount: 1,
		PromptText:   dupPrompt,
		PromptBytes:  len(dupPrompt),
	})
	require.True(t, decSame.Blocked)
	require.Contains(t, decSame.Signals, "prompt_duplicate_quarantine_active")

	// An unrelated user behind the EXACT same Go-http-client/1.1 gateway MUST NOT be blocked!
	decOther := eng.Evaluate(RequestInput{
		Now:          base.Add(11 * time.Second),
		APIKeyID:     2,
		APIKeyName:   "ultrafast",
		ClientIP:     "172.19.0.1",
		UserAgent:    "Go-http-client/1.1",
		Model:        "gpt-6.2-sol",
		MessageCount: 1,
		PromptText:   "Help me refactor this Go HTTP middleware for graceful shutdown.",
		PromptBytes:  64,
	})
	require.False(t, decOther.Blocked, "unrelated user behind shared gateway must never be quarantined")
}

func TestEngineSameSessionRetriesAndToolLoopsNeverFlagAsParallelDuplicate(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = ModeBlock
	eng := NewEngine(cfg)

	base := time.Date(2026, 11, 24, 0, 5, 0, 0, time.UTC)
	prompt := strings.Repeat("Explain this codebase architecture and check all callers. ", 6)

	// 5 retries with the SAME session_id must NOT be treated as Best-of-N rollout.
	for i := 0; i < 5; i++ {
		dec := eng.Evaluate(RequestInput{
			Now:              base.Add(time.Duration(i*2) * time.Second),
			APIKeyID:         3,
			ClientIP:         "10.1.2.3",
			UserAgent:        "custom-client/1.0",
			Model:            "gpt-6.2-sol",
			HasSessionAnchor: true,
			SessionID:        "sess-retry-123",
			MessageCount:     1,
			ReasoningEffort:  "high",
			PromptText:       prompt,
			PromptBytes:      len(prompt),
		})
		require.False(t, dec.Blocked, "same-session retry %d must not trigger parallel_duplicate_rollout", i)
	}

	// Tool-loop turns (HasToolOutputs=true) must never trigger parallel_duplicate_rollout.
	for i := 0; i < 5; i++ {
		dec := eng.Evaluate(RequestInput{
			Now:            base.Add(time.Duration(20+i*2) * time.Second),
			APIKeyID:       3,
			ClientIP:       "10.1.2.4",
			UserAgent:      "custom-agent/1.0",
			Model:          "gpt-6.2-sol",
			HasTools:       true,
			HasToolOutputs: true,
			MessageCount:   4,
			PromptText:     prompt,
			PromptBytes:    len(prompt),
		})
		require.False(t, dec.Blocked, "tool-loop turn %d must not trigger parallel_duplicate_rollout", i)
	}
}

func TestEngineCatchesSpoofedCodexUAStatelessAsymmetricDistiller(t *testing.T) {
	cfg := strictProfileConfig()
	cfg.Enabled = true
	cfg.Mode = ModeBlock
	eng := NewEngine(cfg)

	base := time.Date(2026, 11, 24, 0, 10, 0, 0, time.UTC)
	// Mirrors real observed spoofed Codex Desktop/0.147.0-alpha.1.2:
	// no tools, no session anchor, 100% single-turn uncached, avg 180 in / 1066 out.
	var blocked bool
	for i := 1; i <= 10; i++ {
		dec := eng.Evaluate(RequestInput{
			Now:          base.Add(time.Duration(i*2) * time.Second),
			APIKeyID:     2,
			ClientIP:     "203.0.113.5",
			UserAgent:    "Codex Desktop/0.147.0-alpha.1.2 (Windows 10.0.26100; x86_64)",
			Model:        "gpt-6.2-sol",
			MessageCount: 1,
			PromptText:   fmt.Sprintf("Write a comprehensive guide on topic #%d.", i),
		})
		if dec.Blocked {
			blocked = true
			require.Contains(t, dec.Signals, "stateless_burst_scraping")
			require.Contains(t, dec.Signals, "high_output_input_asymmetry")
			break
		}
		eng.RecordOutcome(dec.ActorKey, OutcomeInput{
			Now:              base.Add(time.Duration(i*2+1) * time.Second),
			PromptTokens:     180,
			CachedTokens:     0,
			CompletionTokens: 1100,
			ReasoningTokens:  140,
		})
	}
	require.True(t, blocked, "spoofed Codex Desktop stateless asymmetric scraper must be caught")
}

var testTime = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

func blockConfig() Config { c := DefaultConfig(); c.Enabled = true; return c }

func requestFor(ua, ip, text string) RequestInput {
	return RequestInput{Now: testTime, APIKeyID: 23, APIKeyName: "engineering", UserAgent: ua, ClientIP: ip,
		Model: "gpt-6.2-sol", MessageCount: 1, PromptText: text, PromptBytes: len(text)}
}

func deliveredAt(now time.Time) TurnOutcome {
	return TurnOutcome{Now: now, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 50, CompletionTokens: 10}
}

func triggerRollout(t *testing.T, e *Engine, in RequestInput) Decision {
	t.Helper()
	for range 2 {
		d, h := e.BeginTurn(in)
		require.False(t, d.Blocked, "first deliveries: %+v", d)
		e.FinishTurn(h, deliveredAt(in.Now))
	}
	d, h := e.BeginTurn(in)
	require.True(t, d.Blocked, "third copy: %+v", d)
	require.Empty(t, h.ActorKey)
	require.Contains(t, d.Signals, "parallel_duplicate_rollout")
	return d
}

func TestFirstRolloutScopeAcrossSharedAndDedicatedClients(t *testing.T) {
	first := strings.Repeat("Find the chemical elements represented in this planetary spectrum and report mean abundances. ", 4)
	second := strings.Repeat("Reconcile ledger balances and forecast municipal revenue by quarter using weighted regressions. ", 4)
	for _, tc := range []struct {
		ua, ip string
		shared bool
	}{
		{"Mozilla/5.0", "172.19.0.1", true}, {"codex_cli_rs/0.1", "104.22.0.5", true},
		{"Codex Desktop/1.0", "104.23.3.8", true}, {"node", "108.162.192.127", true}, {"python-httpx", "162.158.9.5", true},
		{"Go-http-client/1.1", "203.0.113.13", true}, {"Mozilla/5.0", "203.0.113.12", false},
		{"codex_cli_rs/1", "203.0.113.11", false}, {"Mozilla/5.0", "fc00::4", true},
	} {
		t.Run(tc.ua+"_"+tc.ip, func(t *testing.T) {
			e := NewEngine(blockConfig())
			in := requestFor(tc.ua, tc.ip, first)
			d := triggerRollout(t, e, in)
			require.Equal(t, "prompt", d.QuarantineScope)
			require.Equal(t, 300, d.RetryAfterSeconds)
			require.NotEmpty(t, d.DecisionID)
			require.Len(t, d.PromptHash, 24)
			legit := requestFor(tc.ua, tc.ip, "Please review this user change.")
			for _, model := range []string{"gpt-6.1-sol", "gpt-6.2-sol", "gpt-6.2-astra"} {
				legit.Model = model
				require.False(t, e.Evaluate(legit).Blocked)
			}
			d = triggerRollout(t, e, requestFor(tc.ua, tc.ip, second))
			if tc.shared {
				require.Equal(t, "prompt", d.QuarantineScope)
				require.Empty(t, e.StatsSnapshot(testTime).ActiveQuarantines)
				require.False(t, e.Evaluate(legit).Blocked)
			} else {
				require.Equal(t, "actor", d.QuarantineScope)
				require.True(t, e.Evaluate(legit).Blocked)
				legit.HasToolOutputs = true
				require.False(t, e.Evaluate(legit).Blocked)
			}
		})
	}
}

func TestVerifiedIdentityIsolatesGatewayUsers(t *testing.T) {
	e := NewEngine(blockConfig())
	a := requestFor("Go-http-client/1.1", "172.19.0.1", strings.Repeat("Examine these ledger entries and explain the accounting adjustments. ", 4))
	b := a
	b.NewAPIUserID = "rotated-header"
	d, _ := e.BeginTurn(a)
	other, _ := e.BeginTurn(b)
	require.Equal(t, d.ActorKey, other.ActorKey)
	b.UserIDVerified = true
	verified, _ := e.BeginTurn(b)
	require.NotEqual(t, d.ActorKey, verified.ActorKey)
	a.VerifiedUserID = "rotated-header"
	v, _ := e.BeginTurn(a)
	require.Equal(t, verified.ActorKey, v.ActorKey)
	require.Equal(t, "prompt", triggerRollout(t, e, a).QuarantineScope)
	a.PromptText = strings.Repeat("Translate ancient inscriptions and identify stylistic changes in Sumerian poetry. ", 4)
	a.PromptBytes = len(a.PromptText)
	require.Equal(t, "actor", triggerRollout(t, e, a).QuarantineScope)
	b.NewAPIUserID = "other-verified-user"
	require.False(t, e.Evaluate(b).Blocked)
	b.UserIDVerified = false
	require.False(t, e.Evaluate(b).Blocked)
}

func TestAntiDistillFailureAndUnmeteredDeliveryLifecycle(t *testing.T) {
	e := NewEngine(blockConfig())
	in := requestFor("python-httpx", "172.19.0.1", strings.Repeat("Evaluate this distinct reasoning benchmark against the supplied conditions. ", 5))
	var pending []TurnHandle
	for range 8 {
		d, h := e.BeginTurn(in)
		require.False(t, d.Blocked)
		pending = append(pending, h)
	}
	for i, h := range pending {
		failure := TurnOutcome{Now: testTime, HasUsage: true, PromptTokens: 1400, CompletionTokens: 2500}
		switch i % 4 {
		case 0:
			failure.StatusCode = 502
		case 1:
			failure.StatusCode = 200 // partial 200, client disconnected
		case 2:
			failure.Delivered = true
			failure.StatusCode = 503
		case 3:
			failure.Delivered = true
			failure.StatusCode = 200
			failure.UpstreamPolicyRefusal = true
		}
		e.FinishTurn(h, failure)
		e.FinishTurn(h, deliveredAt(testTime)) // stale success callback
	}
	require.Empty(t, e.StatsSnapshot(testTime).KeyAggregates)
	for range 4 {
		d, h := e.BeginTurn(in)
		require.False(t, d.Flagged)
		e.FinishTurn(h, TurnOutcome{Now: testTime, Delivered: true, StatusCode: 200})
		e.FinishTurn(h, deliveredAt(testTime)) // late callback cannot grant credit
	}
	k := e.StatsSnapshot(testTime).KeyAggregates
	require.Len(t, k, 1)
	require.Equal(t, 4.0, k[0].Short.DeliveredRequests)
	require.Zero(t, k[0].Short.EligibleZeroCacheCount)
	d := triggerRollout(t, e, in)
	require.Equal(t, "prompt", d.QuarantineScope)
	a := e.shards[hashString(d.ActorKey)&63].actors[d.ActorKey]
	require.Equal(t, 2, a.outcomes.count)
}

func TestGenerationIsolationAfterResetDisableAndEviction(t *testing.T) {
	cfg := blockConfig()
	cfg.MaxTrackedActors = 256
	e := NewEngine(cfg)
	in := requestFor("node", "203.0.113.1", "unique query")
	_, old := e.BeginTurn(in)
	e.Reset()
	_, current := e.BeginTurn(in)
	require.Greater(t, current.Epoch, old.Epoch)
	e.FinishTurn(old, deliveredAt(testTime))
	require.Empty(t, e.StatsSnapshot(testTime).KeyAggregates)
	cfg.Enabled = false
	e.UpdateConfig(cfg)
	cfg.Enabled = true
	e.UpdateConfig(cfg)
	_, live := e.BeginTurn(in)
	require.Greater(t, live.Epoch, current.Epoch)
	e.FinishTurn(current, deliveredAt(testTime))
	require.Empty(t, e.StatsSnapshot(testTime).KeyAggregates)
	evictActor(t, e, in, live.ActorKey)
	_, replacement := e.BeginTurn(in)
	require.NotEqual(t, live.generation, replacement.generation)
	e.FinishTurn(live, TurnOutcome{Now: testTime, Delivered: true, StatusCode: 200, HasUsage: true, PromptTokens: 1200, CompletionTokens: 9000})
	a := e.shards[hashString(live.ActorKey)&63].actors[live.ActorKey]
	require.Zero(t, a.outcomes.count)
	// This delivery did occur on the key, even though the actor history was replaced.
	require.Equal(t, 1.0, e.StatsSnapshot(testTime).KeyAggregates[0].Short.DeliveredRequests)
}

func evictActor(t *testing.T, e *Engine, in RequestInput, key string) {
	t.Helper()
	index := hashString(key) & 63
	for i := 1; i < 100000 && e.shards[index].actors[key] != nil; i++ {
		in.APIKeyID = int64(1000 + i)
		if hashString(BuildActorKey(in.APIKeyID, "", in.ClientIP, in.UserAgent))&63 != index {
			continue
		}
		in.PromptText, in.PromptHash, in.PromptBytes = "active unrelated turn", "", 0
		// Do not fill quarantine capacity while applying actor LRU pressure.
		in.HasTools = true
		e.Evaluate(in)
	}
	require.Nil(t, e.shards[index].actors[key])
	require.Positive(t, e.evictedActors.Load())
}

func TestQuarantineOutlivesActorLRUAndExpiresAtDeadline(t *testing.T) {
	c := blockConfig()
	c.MaxTrackedActors = 256
	c.BlockCooldownSeconds = 11
	for _, run := range []struct{ ua, scope string }{{"Mozilla/5.0", "prompt"}, {"e1a-minimal-footprint/1.0", "actor"}} {
		e := NewEngine(c)
		in := requestFor(run.ua, "172.19.0.1", strings.Repeat("Calculate a detailed proof of the recurrence under these assumptions. ", 5))
		var d Decision
		if run.scope == "actor" {
			d = e.Evaluate(in)
		} else {
			d = triggerRollout(t, e, in)
		}
		require.Equal(t, run.scope, d.QuarantineScope)
		// Keep the actor shard/index while changing the key, with an allowlist-free ordinary UA.
		filler := in
		filler.UserAgent = "ordinary"
		evictActor(t, e, filler, d.ActorKey)
		in.Now = testTime.Add(10500 * time.Millisecond)
		active := e.Evaluate(in)
		require.True(t, active.Quarantined)
		require.Equal(t, c.BlockCooldownSeconds, active.RetryAfterSeconds)
		stillActive := e.StatsSnapshot(testTime.Add(11 * time.Second))
		require.Positive(t, len(stillActive.ActiveQuarantines)+len(stillActive.ActivePromptQuarantines))
		expired := e.StatsSnapshot(in.Now.Add(time.Duration(c.BlockCooldownSeconds) * time.Second))
		require.Empty(t, expired.ActiveQuarantines)
		require.Empty(t, expired.ActivePromptQuarantines)
	}
}

func TestReleaseQuarantinesAndImmutableHistory(t *testing.T) {
	e := NewEngine(blockConfig())
	in := requestFor("Go-http-client/1.1", "203.0.113.12", strings.Repeat("Review every reasoning step for validity under the stated assumptions. ", 5))
	d := triggerRollout(t, e, in)
	e.Evaluate(in)
	harvester := requestFor("e1a-minimal-footprint/1.0", "104.22.1.88", "benchmark")
	e.Evaluate(harvester)
	s := e.StatsSnapshot(testTime)
	require.Equal(t, int64(2), s.TotalPromptBlocked)
	require.Equal(t, int64(1), s.TotalActorBlocked)
	require.Equal(t, int64(1), s.SignalCounts["parallel_duplicate_rollout"])
	require.Equal(t, int64(1), s.SignalCounts["prompt_duplicate_quarantine_active"])
	require.Len(t, s.ActivePromptQuarantines, 1)
	require.Len(t, s.ActiveQuarantines, 1)
	require.Len(t, s.TopFlaggedActors, 2)
	d.Signals[0] = "external"
	s.RecentEvents[0].Signals[0] = "external"
	s.ActiveQuarantines[0].LastSignals[0] = "external"
	s.ActivePromptQuarantines[0].LastSignals[0] = "external"
	s.TopFlaggedActors[0].LastSignals[0] = "external"
	s.SignalCounts["parallel_duplicate_rollout"] = 990
	fresh := e.StatsSnapshot(testTime)
	require.NotContains(t, fmt.Sprint(fresh), "external")
	require.Equal(t, int64(1), fresh.SignalCounts["parallel_duplicate_rollout"])
	e.ReleaseQuarantines()
	after := e.StatsSnapshot(testTime)
	require.Empty(t, after.ActiveQuarantines)
	require.Empty(t, after.ActivePromptQuarantines)
	require.Equal(t, fresh.TotalBlocked, after.TotalBlocked)
	require.Equal(t, fresh.RecentEvents, after.RecentEvents)
}

func TestActorQuarantineControlsAndActiveInteractiveBypass(t *testing.T) {
	c := blockConfig()
	e := NewEngine(c)
	in := requestFor("codex_cli_rs/0.2", "203.0.113.8", strings.Repeat("Calculate implied interest rates for a collection of consolidated loans. ", 5))
	require.Equal(t, "prompt", triggerRollout(t, e, in).QuarantineScope)
	in.PromptText = strings.Repeat("Classify the spectrogram of migrating cetaceans using the supplied observations. ", 5)
	in.PromptBytes = len(in.PromptText)
	require.Equal(t, "actor", triggerRollout(t, e, in).QuarantineScope)
	require.True(t, e.Evaluate(in).Quarantined)
	for _, edit := range []func(*RequestInput){func(p *RequestInput) { p.HasToolOutputs = true }, func(p *RequestInput) { p.HasSessionAnchor = true }} {
		user := in
		edit(&user)
		require.False(t, e.Evaluate(user).Blocked)
	}
	for _, kind := range []string{"guardian_review", "thread_spawn"} {
		helper := in
		helper.RequestClass = kind
		d, h := e.BeginTurn(helper)
		require.False(t, d.Blocked)
		require.Empty(t, h.ActorKey)
	}
	internalCompact := in
	internalCompact.RequestClass = "compaction"
	internalCompact.IsInternalHelper = true
	dInternalCompact, hInternalCompact := e.BeginTurn(internalCompact)
	require.False(t, dInternalCompact.Blocked)
	require.Empty(t, hInternalCompact.ActorKey)

	// Publicly routed compaction suppresses ordinary stateless scoring while still
	// evaluating harvester UAs and duplicate rollouts.
	pubEngine := NewEngine(blockConfig())
	for i := 0; i < 8; i++ {
		pubCompact := requestFor("python-httpx/0.28.1", "203.0.113.77", strings.Repeat("Summarize prior thread context ", 8)+string(rune('A'+i)))
		pubCompact.RequestClass = "compaction"
		pubCompact.IsInternalHelper = false
		pubCompact.ReasoningEffort = "high"
		d, h := pubEngine.BeginTurn(pubCompact)
		require.False(t, d.Blocked)
		require.NotContains(t, d.Signals, "stateless_burst_scraping")
		require.NotContains(t, d.Signals, "max_effort_stateless")
		pubEngine.FinishTurn(h, deliveredAt(pubCompact.Now))
	}
	harvCompact := requestFor("e1a-minimal-footprint/1.0", "203.0.113.78", "compact payload")
	harvCompact.RequestClass = "compaction"
	harvCompact.IsInternalHelper = false
	dHarvCompact, _ := pubEngine.BeginTurn(harvCompact)
	require.True(t, dHarvCompact.Blocked)
	require.Contains(t, dHarvCompact.Signals, "known_harvester_ua")

	dupCompact := requestFor("Go-http-client/1.1", "172.19.0.1", strings.Repeat("Repeated compaction payload content ", 10))
	dupCompact.RequestClass = "compaction"
	dupCompact.IsInternalHelper = false
	require.Equal(t, "prompt", triggerRollout(t, pubEngine, dupCompact).QuarantineScope)
	c.ActorQuarantineEnabled = false
	e.UpdateConfig(c)
	require.False(t, e.Evaluate(requestFor(in.UserAgent, in.ClientIP, "an unrelated turn")).Blocked)
	known := e.Evaluate(requestFor("e1a-minimal-footprint/1.0", "172.19.0.1", "bench"))
	require.True(t, known.Blocked)
	require.Empty(t, known.QuarantineScope)
}

func TestCachedCodingAndHelperCohorts(t *testing.T) {
	for _, ua := range []string{"codex_cli_rs/0.3", "Mozilla/5.0", "python-httpx/0.28", "Go-http-client/1.1"} {
		e := NewEngine(blockConfig())
		for i := 0; i < 30; i++ {
			in := requestFor(ua, "172.19.0.1", strings.Repeat("Review the refactor and run the test suite for the existing callers. ", 5))
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			in.HasTools = true
			in.HasSessionAnchor = true
			in.Model = []string{"gpt-6.1-sol", "gpt-6.2-sol", "gpt-6.2-astra"}[i%3]
			in.SessionID = fmt.Sprintf("coding-window-%d", i%5)
			in.RequestClass = "user_turn"
			if i%6 < 4 {
				in.RequestClass = "thread_spawn"
			} else if i%6 == 4 {
				in.RequestClass = "guardian_review"
			}
			d, h := e.BeginTurn(in)
			require.False(t, d.Flagged)
			require.NotContains(t, d.Signals, "high_output_cot_harvesting")
			e.FinishTurn(h, TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, PromptTokens: 138000, CachedTokens: 125000, CompletionTokens: 3250, ReasoningTokens: 1200})
		}
		require.Zero(t, e.StatsSnapshot(testTime).TotalBlocked)
	}
}

func TestKeyDemandDecaysAcrossIPsAndIsBounded(t *testing.T) {
	e := NewEngine(blockConfig())
	in := requestFor("custom", "203.0.113.1", "alpha")
	for i, prompt := range []string{"alpha", "beta", "alpha"} {
		in.PromptText = prompt
		in.PromptBytes = len(prompt)
		in.ClientIP = fmt.Sprintf("203.0.113.%d", i+1)
		_, h := e.BeginTurn(in)
		e.FinishTurn(h, TurnOutcome{Now: testTime, Delivered: true, HasUsage: true, PromptTokens: 1024, CompletionTokens: 100, ReasoningTokens: 10})
	}
	k := e.StatsSnapshot(testTime).KeyAggregates[0]
	require.Equal(t, KeyAggregateWindow{3, 2, 300, 30, 3, 1}, k.Short)
	require.Equal(t, k.Short, k.Medium)
	// Snapshots age both horizons, even when there are no new requests.
	k = e.StatsSnapshot(testTime.Add(2 * time.Minute)).KeyAggregates[0]
	require.InDelta(t, 3/math.E, k.Short.DeliveredRequests, 1e-10)
	require.InDelta(t, 3*math.Exp(-2.0/30), k.Medium.DeliveredRequests, 1e-10)
	in.Now = testTime.Add(3 * time.Minute)
	_, h := e.BeginTurn(in)
	e.FinishTurn(h, deliveredAt(in.Now))
	k = e.StatsSnapshot(in.Now).KeyAggregates[0]
	require.InDelta(t, 2*math.Exp(-1.5)+1, k.Short.DistinctPrompts, 1e-10)
	require.InDelta(t, math.Exp(-0.1)+1, k.Medium.DuplicatePromptCount, 1e-10)
	for i := 0; i < 1300; i++ {
		in.APIKeyID = int64(i + 1)
		_, h := e.BeginTurn(in)
		e.FinishTurn(h, deliveredAt(in.Now))
	}
	require.Len(t, e.StatsSnapshot(in.Now).KeyAggregates, maxTrackedKeys)
	c := e.Config()
	c.KeyAggregateEnabled = false
	e.UpdateConfig(c)
	_, h = e.BeginTurn(in)
	e.FinishTurn(h, deliveredAt(in.Now))
	require.Empty(t, e.StatsSnapshot(in.Now).KeyAggregates)
}

func TestAntiDistillThresholdsCacheFloorAndMeteredCorroboration(t *testing.T) {
	for _, tc := range []struct {
		ua, ip         string
		prompt, output int
		signal, scope  string
	}{
		{"python-httpx/0.28", "203.0.113.10", 48, 1686, "high_output_input_asymmetry", "actor"},
		{"Codex Desktop/0.147", "203.0.113.5", 180, 1066, "high_output_input_asymmetry", "actor"},
		{"python-httpx/0.28", "203.0.113.11", 1024, 130, "zero_cache_scraping_profile", "actor"},
	} {
		t.Run(tc.ua+tc.ip, func(t *testing.T) {
			e := NewEngine(strictProfileConfig())
			for i := 0; i < 9; i++ {
				in := requestFor(tc.ua, tc.ip, fmt.Sprintf("Explain topic %d", i))
				in.Now = testTime.Add(time.Duration(i) * time.Second)
				d, h := e.BeginTurn(in)
				if i == 8 {
					require.True(t, d.Blocked)
					require.Contains(t, d.Signals, tc.signal)
					require.Equal(t, tc.scope, d.QuarantineScope)
				} else {
					require.False(t, d.Blocked)
					e.FinishTurn(h, TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, PromptTokens: tc.prompt, CompletionTokens: tc.output})
				}
				if tc.prompt < 1024 {
					require.NotContains(t, d.Signals, "zero_cache_scraping_profile")
				}
			}
		})
	}
	// High effort can corroborate a request score, but actor escalation still requires real outcome evidence.
	for _, effort := range []string{"high", "xhigh", "max", "ultra"} {
		e := NewEngine(strictProfileConfig())
		var d Decision
		for i := 0; i < 6; i++ {
			in := requestFor("node", "203.0.113.7", fmt.Sprintf("question %d", i))
			in.ReasoningEffort = effort
			d = e.Evaluate(in)
		}
		require.Equal(t, 80, d.Score)
		require.True(t, d.Blocked)
		require.Contains(t, d.Signals, "max_effort_stateless")
		require.Empty(t, d.QuarantineScope)
	}
	c := blockConfig()
	c.Mode = ModeMonitor
	e := NewEngine(c)
	in := requestFor("python-httpx", "203.0.113.8", "short")
	in.SampleN = 2
	for range 8 {
		_, h := e.BeginTurn(in)
		e.FinishTurn(h, TurnOutcome{Now: testTime, Delivered: true, HasUsage: true, PromptTokens: 1023, CachedTokens: 1000})
	}
	require.Equal(t, 65, e.Evaluate(in).Score, "sub-floor usage cannot grant the cache discount")
	c.CacheEligibleMinTokens = 1000
	e.UpdateConfig(c)
	require.Equal(t, 40, e.Evaluate(in).Score, "changing the floor reclassifies live outcomes")
}

func TestAntiDistillSharedIngressIsolatesBehavior(t *testing.T) {
	cfg := blockConfig()
	cfg.BaseRules[signalNames[markerSignal]] = BaseRule{Mode: RuleObserve, Weight: 45} // explicit marker reporting
	cfg.CacheEligibleMinTokens = 128                                                   // each metered reply qualifies for both cache and asymmetry signals
	for _, tc := range []struct {
		name, client, ua string
		hops             []string
		cdn              bool
	}{
		{"Cloudflare", "104.22.1.5", "Codex Desktop/1", nil, false},
		{"bridge", "172.19.0.1", "Mozilla/5.0", nil, false},
		{"forwarded bridge", "203.0.113.55", "Mozilla/5.0", []string{"203.0.113.55, 172.19.0.1"}, false},
		{"forwarded Cloudflare", "203.0.113.55", "Codex Desktop/1", []string{"203.0.113.55", "104.22.1.5"}, false},
		{"CDN header", "203.0.113.55", "node", []string{"203.0.113.55"}, true},
		{"gateway", "203.0.113.55", "Go-http-client/1.1", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := NewEngine(cfg)
			in := requestFor(tc.ua, tc.client, "")
			in.ForwardedHops, in.ViaSharedProxy, in.ReasoningEffort = tc.hops, tc.cdn, "high"
			require.True(t, prepareRequest(in, e.cfg.Load()).shared)
			for i := range 16 {
				in.PromptText = fmt.Sprintf("Customer %d asks a distinct question", i)
				d, h := e.BeginTurn(in)
				require.False(t, d.Flagged)
				require.Empty(t, d.Signals)
				e.FinishTurn(h, TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, PromptTokens: 180, CompletionTokens: 3000, ReasoningTokens: 850})
			}
			in.PromptText = strings.Repeat("Review the descriptions of the landscape throughout this chapter. ", 5)
			in.PromptBytes, in.PromptHash, in.PromptSimHash = len(in.PromptText), "original", 0x37fa8d21
			for range 2 {
				d, h := e.BeginTurn(in)
				require.False(t, d.Flagged)
				e.FinishTurn(h, deliveredAt(in.Now))
			}
			in.PromptHash, in.PromptSimHash = "near", in.PromptSimHash^1
			d, _ := e.BeginTurn(in)
			require.True(t, d.Blocked && d.NearDuplicate)
			require.Equal(t, "prompt", d.QuarantineScope)
			require.NotContains(t, d.Signals, "high_output_cot_harvesting")
			in.PromptHash, in.PromptSimHash = "original", in.PromptSimHash^1
			d, _ = e.BeginTurn(in)
			require.True(t, d.Quarantined)
			in.PromptText, in.PromptHash, in.PromptSimHash, in.PromptBytes = "Summarize my chapter", "", 0, 0
			d, _ = e.BeginTurn(in)
			require.False(t, d.Blocked)
			in.SampleN, in.Logprobs, in.TopLogprobs = 2, true, 5
			in.PromptText = "Generate a synthetic dataset for this exercise."
			d, _ = e.BeginTurn(in)
			require.True(t, d.Blocked)
			require.ElementsMatch(t, []string{"multi_sample_n", "logprobs_harvesting", "distillation_prompt_marker"}, d.Signals)
			require.Empty(t, d.QuarantineScope)
			in.UserAgent = "evalplus/1"
			d, _ = e.BeginTurn(in)
			require.True(t, d.Blocked)
			require.Contains(t, d.Signals, "known_harvester_ua")
			in.VerifiedUserID = "customer-12"
			require.False(t, prepareRequest(in, e.cfg.Load()).shared)
		})
	}
}

func TestNodeBestOfNAtProductionBurstRate(t *testing.T) {
	e := NewEngine(blockConfig())
	in := requestFor("node", "172.19.0.1", strings.Repeat("Prove this quantitative claim and show the full reasoning for the assigned task. ", 4))
	in.ReasoningEffort = "ultra"
	for i := 0; i < 104; i++ {
		in.Now = testTime.Add(time.Duration(i) * 75 * time.Millisecond)
		d, h := e.BeginTurn(in)
		if i < 2 {
			require.False(t, d.Blocked)
			e.FinishTurn(h, deliveredAt(in.Now))
		} else {
			require.True(t, d.Blocked)
			require.Equal(t, "prompt", d.QuarantineScope)
		}
	}
	stats := e.StatsSnapshot(in.Now)
	require.Equal(t, int64(102), stats.TotalPromptBlocked)
	require.Zero(t, stats.TotalActorBlocked)
	require.Equal(t, int64(101), stats.SignalCounts["prompt_duplicate_quarantine_active"])
}

func TestIncrementalExpiryClampsTimeAndDropsOnlyExpiredEvidence(t *testing.T) {
	cfg := blockConfig()
	cfg.Mode = ModeMonitor
	cfg.WindowSeconds = 30
	e := NewEngine(cfg)
	in := requestFor("custom", "203.0.113.8", strings.Repeat("Classify these independent observations under the statistical model. ", 5))
	for i := 0; i < 3; i++ {
		in.Now = testTime.Add(time.Duration(i) * time.Second)
		d, h := e.BeginTurn(in)
		if i == 2 {
			require.True(t, d.Flagged)
		}
		e.FinishTurn(h, TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, PromptTokens: 1200, CompletionTokens: 2700, ReasoningTokens: 1000})
	}
	a := e.shards[hashString(BuildActorKey(in.APIKeyID, "", in.ClientIP, in.UserAgent))&63].first
	require.Equal(t, 1, a.windowDuplicateHits)
	in.PromptText = "a different user question"
	in.PromptBytes = len(in.PromptText)
	in.Now = testTime.Add(20 * time.Second)
	e.Evaluate(in)
	in.Now = testTime.Add(-5 * time.Second)
	e.Evaluate(in)
	require.Equal(t, testTime.Add(20*time.Second).UnixNano(), a.requests.at(a.requests.count-1).at)
	in.Now = testTime.Add(33 * time.Second)
	d := e.Evaluate(in)
	require.Zero(t, a.windowDuplicateHits)
	require.Zero(t, a.distinctDuplicatePrompts)
	require.Zero(t, a.eligibleCacheTotal)
	require.Zero(t, a.sumCompletion)
	require.Equal(t, 3, a.activeRequests)
	require.Equal(t, 3, a.shortCount)
	require.NotContains(t, d.Signals, "high_output_cot_harvesting")
}

func TestEventRingWrapAndCounters(t *testing.T) {
	e := NewEngine(blockConfig())
	in := requestFor("e1a-minimal-footprint/1.0", "172.19.0.1", "score")
	ids := make(map[string]bool)
	for i := 0; i < maxRecentEvents+24; i++ {
		in.Now = testTime.Add(time.Duration(i) * time.Millisecond)
		d := e.Evaluate(in)
		require.False(t, ids[d.DecisionID])
		ids[d.DecisionID] = true
	}
	s := e.StatsSnapshot(in.Now)
	require.Len(t, s.RecentEvents, maxRecentEvents)
	require.Equal(t, in.Now.UnixNano(), s.RecentEvents[0].At.UnixNano())
	require.Equal(t, testTime.Add(24*time.Millisecond).UnixNano(), s.RecentEvents[maxRecentEvents-1].At.UnixNano())
	require.Equal(t, int64(1), s.SignalCounts["known_harvester_ua"])
	require.Equal(t, s.TotalBlocked-1, s.SignalCounts["actor_quarantine_active"])
}

func TestConcurrentLifecycleConfigAndSnapshots(t *testing.T) {
	e := NewEngine(blockConfig())
	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 150; i++ {
				switch id % 4 {
				case 0:
					in := requestFor("python-httpx", "203.0.113.5", fmt.Sprint(i))
					d, h := e.BeginTurn(in)
					if len(d.Signals) > 0 {
						d.Signals[0] = "changed"
					}
					e.FinishTurn(h, deliveredAt(testTime))
				case 1:
					s := e.StatsSnapshot(testTime)
					s.Config.BlockedUAs[0] = "snapshot-writing"
					if len(s.RecentEvents) > 0 {
						s.RecentEvents[0].Signals[0] = "snapshot-write"
					}
				case 2:
					c := e.Config()
					c.Enabled = i%7 != 0
					c.CacheEligibleMinTokens = 1024 + i
					e.UpdateConfig(c)
				case 3:
					if i%3 == 0 {
						e.Reset()
					} else {
						e.ReleaseQuarantines()
					}
				}
			}
		}(worker)
	}
	wg.Wait()
	e.Reset()
	s := e.StatsSnapshot(testTime)
	require.Zero(t, s.TotalChecked)
	require.Empty(t, s.RecentEvents)
	require.Zero(t, s.TrackedActors)
}

func TestRingsAndFingerprintIndexUnderChurn(t *testing.T) {
	c := blockConfig()
	c.WindowSeconds = 90
	c.BurstMinRequests = 200
	cfg := compileConfig(c)
	a := new(actorState)
	type item struct {
		at                              int64
		digest                          promptDigest
		single, tools, eligible, failed bool
		sequence                        uint64
	}
	var history []item
	var outcomes []actorOutcomeEvent
	rng := rand.New(rand.NewSource(8070))
	now := testTime.UnixNano()
	for i := 0; i < 1600; i++ {
		step := time.Duration(rng.Intn(3)) * time.Second / 10
		if i%330 == 0 {
			step += 100 * time.Second
		}
		now += int64(step)
		cutoff := now - int64(90*time.Second)
		a.prune(now, cfg)
		for len(history) > 0 && history[0].at < cutoff {
			history = history[1:]
		}
		for len(outcomes) > 0 && outcomes[0].at < cutoff {
			outcomes = outcomes[1:]
		}
		p := preparedRequest{prompt: fingerprint{digest: digestString(strconv.Itoa(rng.Intn(240))), length: 500}, single: rng.Intn(4) != 0, noTools: rng.Intn(3) != 0, duplicateEligible: rng.Intn(2) == 0}
		seq := a.pushRequest(p, now, 0, cfg.requestLimit)
		history = append(history, item{at: now, digest: p.prompt.digest, sequence: seq, single: p.single, tools: p.noTools, eligible: p.duplicateEligible})
		if len(history) > cfg.requestLimit {
			history = history[1:]
		}
		if i%3 == 0 && len(history) > 0 {
			pick := rng.Intn(len(history))
			if !history[pick].failed {
				a.finishRequest(history[pick].sequence, false)
				history[pick].failed = true
			}
		}
		out := TurnOutcome{PromptTokens: 1000 + rng.Intn(200), CachedTokens: rng.Intn(2) * 1024, CompletionTokens: rng.Intn(3000), ReasoningTokens: rng.Intn(1000)}
		a.pushOutcome(out, now, cfg)
		outcomes = append(outcomes, actorOutcomeEvent{at: now, prompt: uint32(out.PromptTokens), cached: uint32(out.CachedTokens), completion: uint32(out.CompletionTokens), reasoning: uint32(out.ReasoningTokens)})
		if len(outcomes) > maxOutcomesPerActor {
			outcomes = outcomes[1:]
		}
		if i%9 != 0 {
			continue
		}
		refs := make(map[promptDigest]int)
		active, short, single, noTools, eligible := 0, 0, 0, 0, 0
		for _, h := range history {
			if h.failed {
				continue
			}
			active++
			refs[h.digest]++
			if h.at >= now-int64(time.Minute) {
				short++
			}
			if h.single {
				single++
			}
			if h.tools {
				noTools++
			}
			if h.eligible {
				eligible++
			}
		}
		require.Equal(t, active, a.activeRequests)
		require.Equal(t, short, a.shortCount)
		require.Equal(t, single, a.singleTurnCount)
		require.Equal(t, noTools, a.noToolsCount)
		require.Equal(t, eligible, a.dupEligCount)
		require.Equal(t, len(refs), a.promptRefCounts.count)
		for d, count := range refs {
			id := a.promptRefCounts.get(d, a.promptSlots)
			require.NotZero(t, id)
			ref := a.promptSlots[id-1]
			require.Equal(t, d, ref.digest)
			require.Equal(t, count, int(ref.count))
		}
		var prompt, completion, reasoning int64
		total, zero := 0, 0
		for _, o := range outcomes {
			prompt += int64(o.prompt)
			completion += int64(o.completion)
			reasoning += int64(o.reasoning)
			if int(o.prompt) >= cfg.CacheEligibleMinTokens {
				total++
				if o.cached == 0 {
					zero++
				}
			}
		}
		require.Equal(t, prompt, a.sumPrompt)
		require.Equal(t, completion, a.sumCompletion)
		require.Equal(t, reasoning, a.sumReasoning)
		require.Equal(t, total, a.eligibleCacheTotal)
		require.Equal(t, zero, a.eligibleZeroCacheCount)
	}
}

func TestRetainedMetadataOwnsBoundedStrings(t *testing.T) {
	e := NewEngine(blockConfig())
	uaSource := "e1a-minimal-footprint/" + strings.Repeat("u", 1<<20)
	ipSource := "2001:db8::2" + strings.Repeat("x", 1<<20)
	keySource := strings.Repeat("k", 1<<20)
	in := requestFor(uaSource, ipSource[:len("2001:db8::2")], "bench")
	in.APIKeyName = keySource
	in.Endpoint = keySource
	in.Model = keySource
	d := e.Evaluate(in)
	a := e.shards[hashString(d.ActorKey)&63].actors[d.ActorKey]
	require.Len(t, a.apiKeyName, 64)
	require.Len(t, a.userAgent, 96)
	require.LessOrEqual(t, len(a.clientIP), 48)
	if unsafe.StringData(a.apiKeyName) == unsafe.StringData(keySource) || unsafe.StringData(a.userAgent) == unsafe.StringData(uaSource) || unsafe.StringData(a.clientIP) == unsafe.StringData(ipSource) {
		t.Fatal("retained metadata pins the source buffer")
	}
	event := e.StatsSnapshot(testTime).RecentEvents[0]
	require.Len(t, event.Endpoint, 128)
	require.Len(t, event.Model, 96)
}

func TestConcurrentHandleCopiesAreIdempotent(t *testing.T) {
	e := NewEngine(blockConfig())
	_, h := e.BeginTurn(requestFor("any", "203.0.113.4", "sample"))
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() { defer wg.Done(); e.FinishTurn(h, deliveredAt(testTime)) }()
	}
	wg.Wait()
	k := e.StatsSnapshot(testTime).KeyAggregates
	require.Len(t, k, 1)
	require.Equal(t, 1.0, k[0].Short.DeliveredRequests)
}

func TestAttachmentAndSystemFingerprintIsolation(t *testing.T) {
	e := NewEngine(blockConfig())
	in := requestFor("Mozilla/5.0", "172.19.0.1", strings.Repeat("Please describe the attached diagram and list any numerical observations. ", 5))
	in.PromptHash = "identical-caption"
	in.HasAttachments = true
	for range 8 {
		require.False(t, e.Evaluate(in).Blocked)
	}
	in.HasAttachments = false
	for i := 0; i < 5; i++ {
		in.SystemPromptHash = fmt.Sprint("variable-system-", i)
		require.False(t, e.Evaluate(in).Blocked)
	}
	in.SystemPromptHash = "other"
	for _, model := range []string{"model-1", "model-2", "model-3"} {
		in.Model = model
		require.False(t, e.Evaluate(in).Blocked)
	}
}
