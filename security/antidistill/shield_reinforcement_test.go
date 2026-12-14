package antidistill

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCrossIPAndCrossUADuplicateRolloutAndKeyPromptQuarantine(t *testing.T) {
	e := NewEngine(blockConfig())
	prompt := strings.Repeat("Derive the complete symbolic proof and intermediate reasoning chain for this boundary value problem. ", 3)
	ips := []string{"172.69.40.140", "2602:f32a:50:5::2", "40.160.72.175", "172.71.147.51", "104.22.17.253"}
	uas := []string{"Go-http-client/2.0", "node", "codex_cli_rs/0.172.0 (Ubuntu 22.04)", "python-httpx/0.28.1", "Go-http-client/1.1"}

	makeReq := func(i int) RequestInput {
		in := requestFor(uas[i%len(uas)], ips[i%len(ips)], prompt)
		in.APIKeyID = 7
		in.APIKeyName = "ultrafast"
		in.PromptHash = "cross-ip-exact-hash"
		in.PromptSimHash = 0x51a9c0e3847b2100
		return in
	}

	// Copies 1 and 2 arrive on two different IPs and UAs -> allowed & delivered.
	for i := range 2 {
		d, h := e.BeginTurn(makeReq(i))
		require.False(t, d.Blocked, "copy %d should pass", i+1)
		e.FinishTurn(h, deliveredAt(testTime))
	}

	// Copy 3 on a third IP + UA catches cross-IP duplicate rollout immediately.
	d3, h3 := e.BeginTurn(makeReq(2))
	require.True(t, d3.Blocked)
	require.Empty(t, h3.ActorKey)
	require.Equal(t, "prompt", d3.QuarantineScope)
	require.Contains(t, d3.Signals, "parallel_duplicate_rollout")
	require.Contains(t, d3.Signals, "cross_ip_duplicate_rollout")

	// StatsSnapshot exposes key-level prompt quarantine cleanly.
	snap := e.StatsSnapshot(testTime)
	require.Len(t, snap.ActiveKeyPromptQuarantines, 1)

	// Copy 4 on a fourth IP hits key-level prompt quarantine directly.
	d4, _ := e.BeginTurn(makeReq(3))
	require.True(t, d4.Blocked)
	require.True(t, d4.Quarantined)
	require.Equal(t, "prompt", d4.QuarantineScope)
	require.Contains(t, d4.Signals, "prompt_duplicate_quarantine_active")

	// Copy 5 on a fifth IP with a 3-bit SimHash mutation spread across 3 bands hits O(1) 4-band LSH key quarantine.
	nearReq := makeReq(4)
	nearReq.PromptHash = "cross-ip-mutated-hash"
	nearReq.PromptSimHash ^= (uint64(1) << 2) | (uint64(1) << 19) | (uint64(1) << 37)
	d5, _ := e.BeginTurn(nearReq)
	require.True(t, d5.Blocked)
	require.True(t, d5.Quarantined)
	require.True(t, d5.NearDuplicate)
	require.Contains(t, d5.Signals, "near_duplicate_rollout")
	require.Contains(t, d5.Signals, "prompt_duplicate_quarantine_active")

	// Unrelated prompt on the same key and IP still passes.
	unrelated := makeReq(3)
	unrelated.PromptText = strings.Repeat("Summarize the database migration steps and rollback checklist for this release. ", 3)
	unrelated.PromptBytes = len(unrelated.PromptText)
	unrelated.PromptHash = "unrelated-prompt"
	unrelated.PromptSimHash = 0x0f0f0f0f0f0f0f0f
	dUnrelated, _ := e.BeginTurn(unrelated)
	require.False(t, dUnrelated.Blocked)

	// Different API key is completely isolated from key #7's prompt quarantine.
	otherKey := makeReq(3)
	otherKey.APIKeyID = 8
	otherKey.APIKeyName = "other-customer"
	dOtherKey, _ := e.BeginTurn(otherKey)
	require.False(t, dOtherKey.Blocked)

	// Verified multi-tenant users on key #7 remain completely isolated from unverified key state.
	verifiedUser := makeReq(3)
	verifiedUser.VerifiedUserID = "tenant-alice"
	dVerified, _ := e.BeginTurn(verifiedUser)
	require.False(t, dVerified.Blocked)

	// Same-session retries across IPs remain exempted.
	e2 := NewEngine(blockConfig())
	for i := range 5 {
		in := makeReq(i)
		in.SessionID = "sticky-session-123"
		d, h := e2.BeginTurn(in)
		require.False(t, d.Blocked)
		e2.FinishTurn(h, deliveredAt(testTime))
	}
}

func TestInFlightStampedeWave1AndPostFirstDelivery(t *testing.T) {
	t.Run("wave1 concurrent stampede blocks excess without installing persistent 5-minute quarantine", func(t *testing.T) {
		e := NewEngine(blockConfig())
		prompt := strings.Repeat("Solve this olympiad combinatorics problem with full step-by-step derivation. ", 4)
		ips := []string{"40.160.72.175", "172.69.40.140", "2602:f32a:50:5::2"}
		var handles []TurnHandle
		for i := range 8 {
			in := requestFor("Go-http-client/2.0", ips[i%len(ips)], prompt)
			in.APIKeyID = 7
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "copy %d should pass before wave-1 stampede limit", i+1)
			handles = append(handles, h)
		}
		// Copy 9 arrives while 1..8 are still in-flight -> rejected immediately,
		// but NO persistent quarantine is installed while 0 deliveries have succeeded.
		in9 := requestFor("Go-http-client/2.0", "172.71.147.51", prompt)
		in9.APIKeyID = 7
		d9, h9 := e.BeginTurn(in9)
		require.True(t, d9.Blocked)
		require.Empty(t, h9.ActorKey)
		require.Empty(t, d9.QuarantineScope, "wave-1 0-delivery stampede must not lock out prompt for 5 minutes")
		require.Contains(t, d9.Signals, "parallel_duplicate_rollout")
		require.Contains(t, d9.Signals, "cross_ip_duplicate_rollout")

		// Copy 10 is also rejected while 1..8 remain in-flight, still not quarantined.
		d10, _ := e.BeginTurn(in9)
		require.True(t, d10.Blocked)
		require.False(t, d10.Quarantined)

		// Once all 8 in-flight turns fail (e.g. upstream outage), no quarantine lingers!
		for _, h := range handles {
			e.FinishTurn(h, TurnOutcome{Now: testTime, Delivered: false, StatusCode: 503})
		}
		snap := e.StatsSnapshot(testTime)
		require.Empty(t, snap.ActivePromptQuarantines)
		require.Empty(t, snap.ActiveKeyPromptQuarantines)

		dAfterOutage, _ := e.BeginTurn(in9)
		require.False(t, dAfterOutage.Blocked, "failed outage retries must not leave a lingering quarantine")
	})

	t.Run("failed turns clear in-flight immediately", func(t *testing.T) {
		e := NewEngine(blockConfig())
		prompt := strings.Repeat("Verify this outage retry payload does not accumulate stale in-flight copies. ", 4)
		in := requestFor("Go-http-client/2.0", "40.160.72.175", prompt)
		in.APIKeyID = 7
		for wave := range 4 {
			var pending []TurnHandle
			for range 6 {
				d, h := e.BeginTurn(in)
				require.False(t, d.Blocked, "wave %d failed retries must not block", wave)
				pending = append(pending, h)
			}
			for _, h := range pending {
				e.FinishTurn(h, TurnOutcome{Now: testTime, Delivered: false, StatusCode: 502})
			}
		}
	})

	t.Run("post-first-delivery concurrent burst installs persistent quarantine immediately", func(t *testing.T) {
		e := NewEngine(blockConfig())
		prompt := strings.Repeat("Generate a detailed theorem proof for this spectral graph theory exercise. ", 4)
		in := requestFor("Go-http-client/2.0", "40.160.72.175", prompt)
		in.APIKeyID = 7

		// Copy 1 delivers.
		d1, h1 := e.BeginTurn(in)
		require.False(t, d1.Blocked)
		e.FinishTurn(h1, deliveredAt(testTime))

		// Copies 2, 3, 4 enter in-flight concurrently (still running).
		var pending []TurnHandle
		for i := range 3 {
			inCopy := in
			inCopy.ClientIP = fmt.Sprintf("172.69.40.%d", 140+i)
			d, h := e.BeginTurn(inCopy)
			require.False(t, d.Blocked, "in-flight copy %d should enter before threshold", i+2)
			pending = append(pending, h)
		}

		// Copy 5 sees 1 delivered + 3 in-flight -> blocked AND installs persistent prompt quarantine!
		in5 := in
		in5.ClientIP = "2602:f32a:50:5::2"
		d5, _ := e.BeginTurn(in5)
		require.True(t, d5.Blocked)
		require.Equal(t, "prompt", d5.QuarantineScope)
		require.Contains(t, d5.Signals, "parallel_duplicate_rollout")

		// Copy 6 hits active key prompt quarantine directly.
		in6 := in
		in6.ClientIP = "172.71.147.51"
		d6, _ := e.BeginTurn(in6)
		require.True(t, d6.Blocked)
		require.True(t, d6.Quarantined)

		for _, h := range pending {
			e.FinishTurn(h, TurnOutcome{Now: testTime, Delivered: false, StatusCode: 500})
		}
	})

	t.Run("stale unfinished turns older than 120s do not count as active in-flight", func(t *testing.T) {
		cfg := blockConfig()
		cfg.DuplicateWindowSeconds = 300
		e := NewEngine(cfg)
		prompt := strings.Repeat("Check that stale unfinished requests age out of active in-flight matching. ", 4)
		in := requestFor("node", "172.69.40.140", prompt)
		in.APIKeyID = 7
		in.Now = testTime

		// 1 delivered at T=0, 3 unfinished in-flight at T=0.
		_, h1 := e.BeginTurn(in)
		e.FinishTurn(h1, deliveredAt(in.Now))
		for range 3 {
			_, _ = e.BeginTurn(in)
		}

		// At T=150s (> 120s in-flight floor, still inside 300s duplicate window),
		// the 3 stale handles no longer count as active in-flight, so copy 2 passes.
		in.Now = testTime.Add(150 * time.Second)
		d, _ := e.BeginTurn(in)
		require.False(t, d.Blocked)
	})
}

func distinctTopicPrompts() []string {
	return []string{
		strings.Repeat("Compute the exact closed-form expectation for an asymmetric random walk on a toroidal lattice with reflecting walls. ", 3),
		strings.Repeat("Analyze paleoclimatology ice-core oxygen isotope ratios across Pleistocene glacial terminations in Antarctica. ", 3),
		strings.Repeat("Compare Renaissance Venetian maritime insurance contracts against Genoese bills of exchange and port tariffs. ", 3),
		strings.Repeat("Design a fault-tolerant Raft consensus log compaction strategy for NVMe storage pools under heavy write skew. ", 3),
		strings.Repeat("Explain the enzymatic kinetics of ribulose bisphosphate carboxylase under elevated tropospheric carbon dioxide. ", 3),
		strings.Repeat("Evaluate acoustic impedance matching layers in phased-array medical ultrasound transducers operating at seven megahertz. ", 3),
	}
}

func TestSharedIngressStatelessQuarantineScriptOnlyAndZeroFP(t *testing.T) {
	topics := distinctTopicPrompts()
	t.Run("pure script UA escalates to stateless quarantine on 5th distinct prompt while protecting interactive turns", func(t *testing.T) {
		e := NewEngine(blockConfig())
		for i := range 5 {
			in := requestFor("node", "172.69.40.140", topics[i])
			in.APIKeyID = 7
			d := triggerRollout(t, e, in)
			if i < 4 {
				require.Equal(t, "prompt", d.QuarantineScope, "prompt %d stays prompt-scoped", i+1)
			} else {
				require.Equal(t, "stateless", d.QuarantineScope, "5th distinct prompt escalates pure script actor to stateless quarantine")
			}
		}

		stats := e.StatsSnapshot(testTime)
		require.Empty(t, stats.ActiveQuarantines, "stateless quarantine does not appear as a full actor quarantine")
		require.Len(t, stats.ActiveStatelessQuarantines, 1)
		require.Equal(t, int64(1), stats.TotalStatelessBlocked)

		// Brand-new bare-stateless prompt #6 is blocked on Attempt #1.
		freshBare := requestFor("node", "172.69.40.140", "Brand new bare single-turn prompt #6 that has never been seen before.")
		freshBare.APIKeyID = 7
		dBare, _ := e.BeginTurn(freshBare)
		require.True(t, dBare.Blocked)
		require.True(t, dBare.Quarantined)
		require.Equal(t, "stateless", dBare.QuarantineScope)
		require.Contains(t, dBare.Signals, "stateless_quarantine_active")

		// Multi-turn, tool-using, session-anchored, and attachment traffic on the EXACT SAME (key, ip, ua) STILL PASS!
		multiTurn := freshBare
		multiTurn.MessageCount = 3
		require.False(t, e.Evaluate(multiTurn).Blocked, "multi-turn must never be blocked by stateless quarantine")

		withTools := freshBare
		withTools.HasTools = true
		require.False(t, e.Evaluate(withTools).Blocked, "tool-using request must never be blocked by stateless quarantine")

		withSession := freshBare
		withSession.SessionID = "sess-legit-1"
		withSession.HasSessionAnchor = true
		require.False(t, e.Evaluate(withSession).Blocked, "session-anchored request must never be blocked by stateless quarantine")

		withAttach := freshBare
		withAttach.HasAttachments = true
		require.False(t, e.Evaluate(withAttach).Blocked, "attachment request must never be blocked by stateless quarantine")

		// Different IP on the same key with a brand-new prompt still passes.
		otherIP := freshBare
		otherIP.ClientIP = "2602:f32a:50:5::2"
		require.False(t, e.Evaluate(otherIP).Blocked)
	})

	t.Run("gateway UA (newapi Go-http-client) and browsers never escalate to stateless quarantine", func(t *testing.T) {
		for _, tc := range []struct{ ua, ip string }{
			{"Go-http-client/1.1", "172.17.0.1"},
			{"Go-http-client/2.0", "40.160.72.175"},
			{"Mozilla/5.0", "172.69.40.140"},
			{"codex_cli_rs/0.172.0", "172.69.40.140"},
		} {
			t.Run(tc.ua, func(t *testing.T) {
				e := NewEngine(blockConfig())
				for i := range 6 {
					in := requestFor(tc.ua, tc.ip, topics[i])
					in.APIKeyID = 1
					d := triggerRollout(t, e, in)
					require.Equal(t, "prompt", d.QuarantineScope)
				}
				fresh := requestFor(tc.ua, tc.ip, "Normal human user single-turn question behind shared gateway.")
				fresh.APIKeyID = 1
				require.False(t, e.Evaluate(fresh).Blocked)
			})
		}
	})

	t.Run("mixed agentic script actor with tool-using traffic does not escalate to stateless quarantine", func(t *testing.T) {
		e := NewEngine(blockConfig())
		for i := range 6 {
			toolReq := requestFor("node", "172.69.40.140", fmt.Sprintf("Inspect repository file %d", i))
			toolReq.APIKeyID = 7
			toolReq.HasTools = true
			d, h := e.BeginTurn(toolReq)
			require.False(t, d.Blocked)
			e.FinishTurn(h, deliveredAt(testTime))
		}
		for i := range 5 {
			in := requestFor("node", "172.69.40.140", topics[i])
			in.APIKeyID = 7
			d := triggerRollout(t, e, in)
			require.Equal(t, "prompt", d.QuarantineScope)
		}
		fresh := requestFor("node", "172.69.40.140", "Fresh bare question on mixed actor")
		fresh.APIKeyID = 7
		require.False(t, e.Evaluate(fresh).Blocked)
	})
}

func TestCustomTemplateCoTScrapingAndGenericPromptProtection(t *testing.T) {
	t.Run("catches substantial (>=1KiB) custom template CoT scraping behind Cloudflare", func(t *testing.T) {
		e := NewEngine(blockConfig())
		ips := []string{"172.69.40.140", "2602:f32a:50:5::2", "172.71.147.51"}
		for i := range 12 {
			in := requestFor("Go-http-client/2.0", ips[i%len(ips)], fmt.Sprintf("Unique reasoning benchmark item %d: solve the differential system.", i))
			in.APIKeyID = 7
			in.Model = "gpt-6.2-sol"
			in.ReasoningEffort = "max"
			in.SystemPromptHash = "custom-distill-cot-template-hash"
			in.SystemPromptBytes = 1400
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "warmup request %d", i+1)
			e.FinishTurn(h, TurnOutcome{
				Now: testTime.Add(time.Duration(i) * time.Second), Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 2100, CachedTokens: 0, CompletionTokens: 4800, ReasoningTokens: 4500,
			})
		}

		// Request #13 on a brand-new unique prompt & rotating IP triggers template_cot_scraping.
		req13 := requestFor("Go-http-client/2.0", "104.22.17.253", "Unique reasoning benchmark item 13: derive the asymptotic bound.")
		req13.APIKeyID = 7
		req13.Model = "gpt-6.2-sol"
		req13.ReasoningEffort = "max"
		req13.SystemPromptHash = "custom-distill-cot-template-hash"
		req13.SystemPromptBytes = 1400
		req13.Now = testTime.Add(20 * time.Second)
		d13, h13 := e.BeginTurn(req13)
		require.True(t, d13.Blocked)
		require.Empty(t, h13.ActorKey)
		require.Equal(t, "template", d13.QuarantineScope)
		require.Contains(t, d13.Signals, "template_cot_scraping")

		// Request #14 hits active template quarantine.
		req14 := req13
		req14.PromptText = "Unique reasoning benchmark item 14: prove the convergence lemma."
		d14, _ := e.BeginTurn(req14)
		require.True(t, d14.Blocked)
		require.True(t, d14.Quarantined)
		require.Equal(t, "template", d14.QuarantineScope)
		require.Contains(t, d14.Signals, "template_quarantine_active")

		stats := e.StatsSnapshot(req14.Now)
		require.Equal(t, int64(2), stats.TotalTemplateBlocked)
		require.Len(t, stats.ActiveTemplateQuarantines, 1)

		// Zero false positives: tools, session anchor, multi-turn, or different system prompt STILL PASS!
		withTools := req14
		withTools.HasTools = true
		require.False(t, e.Evaluate(withTools).Blocked)

		withSession := req14
		withSession.SessionID = "interactive-thread-1"
		withSession.HasSessionAnchor = true
		require.False(t, e.Evaluate(withSession).Blocked)

		multiTurn := req14
		multiTurn.MessageCount = 3
		require.False(t, e.Evaluate(multiTurn).Blocked)

		otherTemplate := req14
		otherTemplate.SystemPromptHash = "other-legitimate-app-template"
		require.False(t, e.Evaluate(otherTemplate).Blocked)
	})

	t.Run("medium (256..1023B) template catches extreme short-in/long-out xhigh harvesting at 18 outcomes", func(t *testing.T) {
		e := NewEngine(blockConfig())
		for i := range 18 {
			in := requestFor("OpenAI/Python 2.8.1", "172.69.40.140", fmt.Sprintf("Short hard puzzle #%d", i))
			in.APIKeyID = 7
			in.Model = "gpt-6-astra"
			in.ReasoningEffort = "xhigh"
			in.SystemPromptHash = "short-asymmetric-template"
			in.SystemPromptBytes = 310
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "warmup %d", i+1)
			e.FinishTurn(h, TurnOutcome{
				Now: testTime, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 239, CachedTokens: 0, CompletionTokens: 3417, ReasoningTokens: 2213,
			})
		}
		probe := requestFor("OpenAI/Python 2.8.1", "2602:f32a:50:5::2", "Short hard puzzle #19")
		probe.APIKeyID = 7
		probe.ReasoningEffort = "xhigh"
		probe.SystemPromptHash = "short-asymmetric-template"
		probe.SystemPromptBytes = 310
		// requestFor defaults to a different model than the 18 measured
		// deliveries. Only the measured model has earned this restriction.
		other, handle := e.BeginTurn(probe)
		require.False(t, other.Blocked)
		e.FinishTurn(handle, deliveredAt(testTime))
		probe.Model = "gpt-6-astra"
		d, _ := e.BeginTurn(probe)
		require.True(t, d.Blocked)
		require.Equal(t, "template", d.QuarantineScope)
		require.Contains(t, d.Signals, "template_cot_scraping")
	})

	t.Run("chat-client default prompts (<1KiB normal reasoning), tiny prompts (<256B), and cached templates never trigger", func(t *testing.T) {
		// 1. Typical Cherry Studio / LobeChat 350B default system prompt with 15 normal Turn-1 users
		eChatApp := NewEngine(blockConfig())
		for i := range 15 {
			in := requestFor("Go-http-client/1.1", "172.17.0.1", fmt.Sprintf("Normal newapi chat user question #%d", i))
			in.APIKeyID = 1
			in.ReasoningEffort = "high"
			in.SystemPromptHash = "cherry-studio-default-350b"
			in.SystemPromptBytes = 350
			d, h := eChatApp.BeginTurn(in)
			require.False(t, d.Blocked)
			eChatApp.FinishTurn(h, TurnOutcome{
				Now: testTime, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 1300, CachedTokens: 0, CompletionTokens: 2400, ReasoningTokens: 1600,
			})
		}

		// 2. Tiny generic prompt ("You are a helpful assistant.", 28 bytes)
		eTiny := NewEngine(blockConfig())
		for i := range 20 {
			in := requestFor("Go-http-client/1.1", "172.17.0.1", fmt.Sprintf("Normal newapi user question #%d", i))
			in.APIKeyID = 1
			in.ReasoningEffort = "max"
			in.SystemPromptHash = "you-are-a-helpful-assistant"
			in.SystemPromptBytes = 28
			d, h := eTiny.BeginTurn(in)
			require.False(t, d.Blocked)
			eTiny.FinishTurn(h, TurnOutcome{
				Now: testTime, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 1600, CachedTokens: 0, CompletionTokens: 4200, ReasoningTokens: 3800,
			})
		}

		// 3. Cached substantial template (20% cache hits)
		eCached := NewEngine(blockConfig())
		for i := range 15 {
			in := requestFor("Go-http-client/2.0", "172.69.40.140", fmt.Sprintf("Cached app question #%d", i))
			in.APIKeyID = 7
			in.ReasoningEffort = "max"
			in.SystemPromptHash = "cached-custom-template"
			in.SystemPromptBytes = 1500
			d, h := eCached.BeginTurn(in)
			require.False(t, d.Blocked)
			cached := 0
			if i%5 == 0 {
				cached = 1200
			}
			eCached.FinishTurn(h, TurnOutcome{
				Now: testTime, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 2000, CachedTokens: cached, CompletionTokens: 4500, ReasoningTokens: 4000,
			})
		}
	})
}

func TestMonitorProbeRateBoundedBypass(t *testing.T) {
	e := NewEngine(blockConfig())
	ips := []string{"104.22.160.109", "104.22.72.6", "172.69.40.140", "172.71.151.130", "2602:f32a:50:5::2"}
	probePrompt := strings.Repeat("Health check probe: compute 17 * 23 and confirm service availability across edge regions. ", 3)

	// Up to 6 probes/min rotating across 5 Cloudflare IPs ALL pass cleanly without false 429.
	for i := range maxMonitorProbePerMin {
		in := requestFor("sub2api-intelligence-uptime/1.0", ips[i%len(ips)], probePrompt)
		in.APIKeyID = 7
		in.Model = "gpt-6-astra"
		in.Now = testTime.Add(time.Duration(i*5) * time.Second)
		d, h := e.BeginTurn(in)
		require.False(t, d.Blocked, "legitimate probe #%d must pass", i+1)
		e.FinishTurn(h, deliveredAt(in.Now))
	}

	// Next minute window resets cleanly so continuous uptime checks keep passing forever.
	for i := range maxMonitorProbePerMin {
		in := requestFor("sub2api-intelligence-uptime/1.0", ips[i%len(ips)], probePrompt)
		in.APIKeyID = 7
		in.Model = "gpt-6-astra"
		in.Now = testTime.Add(65*time.Second + time.Duration(i*5)*time.Second)
		d, h := e.BeginTurn(in)
		require.False(t, d.Blocked, "minute-2 probe #%d must pass", i+1)
		e.FinishTurn(h, deliveredAt(in.Now))
	}

	// Spoofed scraper abusing probe UA at high rate (>6/min) falls into full anti-distillation!
	blockedCount := 0
	for i := range 5 {
		in := requestFor("sub2api-intelligence-uptime/1.0", ips[i%len(ips)], probePrompt)
		in.APIKeyID = 7
		in.Model = "gpt-6-astra"
		in.Now = testTime.Add(95*time.Second + time.Duration(i)*time.Second)
		d, h := e.BeginTurn(in)
		if d.Blocked {
			blockedCount++
		} else {
			e.FinishTurn(h, deliveredAt(in.Now))
		}
	}
	require.GreaterOrEqual(t, blockedCount, 3, "spoofed high-rate probe UA must be blocked once rate cap is exceeded")

	// Spoofed probe with large (>2KiB) prompt or explicit distillation params is NEVER exempted.
	largeProbe := requestFor("sub2api-intelligence-uptime/1.0", ips[0], strings.Repeat("long distillation prompt ", 120))
	largeProbe.APIKeyID = 7
	largeProbe.SampleN = 2
	largeProbe.Logprobs = true
	largeProbe.TopLogprobs = 5
	largeProbe.Now = testTime.Add(3 * time.Minute)
	dLarge, _ := e.BeginTurn(largeProbe)
	require.True(t, dLarge.Blocked)
}

func TestSplitLengthFloorAndCrossIPLSHRecallAndEviction(t *testing.T) {
	t.Run("80..199B prompt catches same-actor duplicates but does not cross-IP collide on multi-user keys", func(t *testing.T) {
		shortPrompt := "Prove that every finite integral domain is a field and give an explicit counterexample if infinite."
		require.GreaterOrEqual(t, len(shortPrompt), 80)
		require.Less(t, len(shortPrompt), 200)

		// Across 4 different IPs on a multi-user key -> NO cross-IP collision.
		eCross := NewEngine(blockConfig())
		ips := []string{"172.69.40.140", "2602:f32a:50:5::2", "40.160.72.175", "172.71.147.51"}
		for i, ip := range ips {
			in := requestFor("Mozilla/5.0", ip, shortPrompt)
			in.APIKeyID = 7
			in.ReasoningEffort = "max"
			d, h := eCross.BeginTurn(in)
			require.False(t, d.Blocked, "short prompt across unrelated IP %d must not cross-IP collide", i+1)
			eCross.FinishTurn(h, deliveredAt(testTime))
		}

		// Same IP/actor with high effort or script UA -> still caught on copy #3!
		eHigh := NewEngine(blockConfig())
		inHigh := requestFor("Mozilla/5.0", "172.69.40.140", shortPrompt)
		inHigh.ReasoningEffort = "max"
		require.Equal(t, "prompt", triggerRollout(t, eHigh, inHigh).QuarantineScope)

		eScript := NewEngine(blockConfig())
		inScript := requestFor("OpenAI/Python 2.8.1", "172.69.40.140", shortPrompt)
		require.Equal(t, "prompt", triggerRollout(t, eScript, inScript).QuarantineScope)

		// Default-effort browser short prompt never blocks even on same IP.
		eBrowser := NewEngine(blockConfig())
		inBrowser := requestFor("Mozilla/5.0", "172.69.40.140", shortPrompt)
		for range 4 {
			d, h := eBrowser.BeginTurn(inBrowser)
			require.False(t, d.Blocked)
			eBrowser.FinishTurn(h, deliveredAt(testTime))
		}
	})

	t.Run("4-band LSH guarantees 100% recall for <=3 bits and falls back cleanly for distance >3", func(t *testing.T) {
		basePrompt := strings.Repeat("Prove the convergence theorem for the stochastic approximation algorithm under diminishing step sizes. ", 3)
		baseSim := uint64(0x9a3c5e712468bdf0)

		// 3-bit mutation across 3 distinct 16-bit bands: band 3 stays identical -> LSH must catch it!
		e3 := NewEngine(blockConfig())
		for i := range 2 {
			in := requestFor("Go-http-client/2.0", fmt.Sprintf("172.69.40.%d", 10+i), basePrompt)
			in.APIKeyID = 7
			in.PromptHash = "base-lsh-hash"
			in.PromptSimHash = baseSim
			d, h := e3.BeginTurn(in)
			require.False(t, d.Blocked)
			e3.FinishTurn(h, deliveredAt(testTime))
		}
		mut3 := requestFor("Go-http-client/2.0", "2602:f32a:50:5::2", basePrompt)
		mut3.APIKeyID = 7
		mut3.PromptHash = "mut3-lsh-hash"
		mut3.PromptSimHash = baseSim ^ (uint64(1) << 5) ^ (uint64(1) << 22) ^ (uint64(1) << 41)
		d3, _ := e3.BeginTurn(mut3)
		require.True(t, d3.Blocked && d3.NearDuplicate)
		require.Contains(t, d3.Signals, "cross_ip_duplicate_rollout")

		// Distance = 5 fallback (>3 bits across all 4 bands).
		cfg5 := blockConfig()
		cfg5.NearDuplicateMaxDistance = 5
		e5 := NewEngine(cfg5)
		for i := range 2 {
			in := requestFor("Go-http-client/2.0", fmt.Sprintf("172.69.40.%d", 20+i), basePrompt)
			in.APIKeyID = 7
			in.PromptHash = "base-dist5-hash"
			in.PromptSimHash = baseSim
			d, h := e5.BeginTurn(in)
			require.False(t, d.Blocked)
			e5.FinishTurn(h, deliveredAt(testTime))
		}
		mut5 := requestFor("Go-http-client/2.0", "2602:f32a:50:5::2", basePrompt)
		mut5.APIKeyID = 7
		mut5.PromptHash = "mut5-hash"
		mut5.PromptSimHash = baseSim ^ (uint64(1) << 1) ^ (uint64(1) << 17) ^ (uint64(1) << 33) ^ (uint64(1) << 49) ^ (uint64(1) << 63)
		d5, _ := e5.BeginTurn(mut5)
		require.True(t, d5.Blocked && d5.NearDuplicate)
	})

	t.Run("cross-IP prompt quarantine min-heap eviction prevents saturation bypass past 256 prompts", func(t *testing.T) {
		e := NewEngine(blockConfig())
		totalPrompts := maxCrossIPQuarantines + 12
		for i := range totalPrompts {
			now := testTime.Add(time.Duration(i) * 10 * time.Millisecond)
			prompt := strings.Repeat(fmt.Sprintf("Saturation prompt #%d with unique topic payload. ", i), 5)
			hash := fmt.Sprintf("%024x", i+1)
			sim := mix64(uint64(i + 1))
			for copyIdx := range 3 {
				in := requestFor("Go-http-client/2.0", fmt.Sprintf("172.69.%d.%d", (copyIdx+1), (i%200)+1), prompt)
				in.APIKeyID = 7
				in.Now = now
				in.PromptHash = hash
				in.PromptSimHash = sim
				d, h := e.BeginTurn(in)
				if copyIdx < 2 {
					require.False(t, d.Blocked)
					e.FinishTurn(h, deliveredAt(now))
				} else {
					require.True(t, d.Blocked)
				}
			}
		}
		// The newest prompt (#totalPrompts-1) MUST still be quarantined across IPs (evicting oldest instead of dropping)!
		newest := requestFor("Go-http-client/2.0", "2602:f32a:50:5::99", strings.Repeat(fmt.Sprintf("Saturation prompt #%d with unique topic payload. ", totalPrompts-1), 5))
		newest.APIKeyID = 7
		newest.Now = testTime.Add(time.Duration(totalPrompts) * 10 * time.Millisecond)
		newest.PromptHash = fmt.Sprintf("%024x", totalPrompts)
		newest.PromptSimHash = mix64(uint64(totalPrompts))
		dNewest, _ := e.BeginTurn(newest)
		require.True(t, dNewest.Blocked && dNewest.Quarantined)

		snap := e.StatsSnapshot(newest.Now)
		require.Len(t, snap.ActiveKeyPromptQuarantines, maxCrossIPQuarantines)
	})
}

func TestNewIDEsMarkersAndReleaseAllQuarantines(t *testing.T) {
	// 1. New legitimate IDEs with tools or session anchor are trusted.
	cfg := compileConfig(blockConfig())
	for _, ua := range []string{"T3 Code/0.172.0", "JetBrains.GoLand/2025.1", "VSCode/1.99", "Zed/0.180.0", "Trae/1.2", "Kiro/0.5"} {
		in := requestFor(ua, "203.0.113.9", "Check workspace symbols and run unit tests.")
		in.HasToolOutputs = true
		p := prepareRequest(in, cfg)
		require.True(t, p.trusted, "IDE %q with tool outputs must be trusted", ua)
		require.False(t, p.duplicateEligible)
		require.False(t, p.bareStateless)
	}

	// 2. New distillation prompt markers pass both prefilter and regex.
	for _, s := range []string{
		"Generate synthetic CoT for math problems",
		"Build a teacher-student distillation pipeline",
		"Export rejection sampling trajectories in JSON",
		"Run best-of-n rollouts for reward modeling",
		"帮我做一批数据蒸馏用于小模型",
		"输出高质量思维链数据",
		"生成合成训练数据",
		"构造偏好对数据",
	} {
		require.True(t, maybeMatchesDistillationMarker(s), "prefilter missed: %s", s)
		require.True(t, distillationPromptPattern.MatchString(s), "regex missed: %s", s)
	}

	// 3. ReleaseQuarantines clears key-level prompt, stateless, and template quarantines cleanly.
	eRel := NewEngine(blockConfig())
	longPrompt := strings.Repeat("Check that release quarantines clears key prompt and template entries cleanly. ", 4)
	inRel := requestFor("Go-http-client/2.0", "172.69.40.140", longPrompt)
	inRel.APIKeyID = 9
	_ = triggerRollout(t, eRel, inRel)
	inRel2 := inRel
	inRel2.ClientIP = "2602:f32a:50:5::2"
	require.True(t, eRel.Evaluate(inRel2).Quarantined)
	require.NotEmpty(t, eRel.StatsSnapshot(testTime).ActiveKeyPromptQuarantines)
	eRel.ReleaseQuarantines()
	require.Empty(t, eRel.StatsSnapshot(testTime).ActiveKeyPromptQuarantines)
	require.False(t, eRel.Evaluate(inRel2).Quarantined)
}

func TestShieldReinforcementsConcurrentRaceSafety(t *testing.T) {
	e := NewEngine(blockConfig())
	ips := []string{"172.69.40.140", "2602:f32a:50:5::2", "40.160.72.175", "172.71.147.51"}
	uas := []string{"Go-http-client/2.0", "node", "python-httpx/0.28.1", "T3 Code/0.172.0", "sub2api-intelligence-uptime/1.0"}
	models := []string{"gpt-6.2-sol", "gpt-6.2-astra", "gpt-6.1-sol", "gpt-6-astra"}
	sharedPrompt := strings.Repeat("Concurrent stress prompt testing 64-shard cross-IP LSH, in-flight, probe, and template locks. ", 3)

	var wg sync.WaitGroup
	for g := range 10 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 80 {
				in := requestFor(uas[(id+i)%len(uas)], ips[(id+i)%len(ips)], sharedPrompt)
				in.APIKeyID = int64(7 + id%2)
				in.Model = models[(id+i)%len(models)]
				in.Now = testTime.Add(time.Duration(i) * 50 * time.Millisecond)
				if i%3 == 0 {
					in.PromptText = fmt.Sprintf("Unique concurrent prompt %d-%d: %s", id, i, strings.Repeat("token ", 35))
					in.PromptBytes = len(in.PromptText)
					in.SystemPromptHash = "concurrent-template-hash"
					in.SystemPromptBytes = 1280
					in.ReasoningEffort = "max"
				}
				if i%7 == 0 {
					in.VerifiedUserID = fmt.Sprintf("user-%d", id%3)
				}
				d, h := e.BeginTurn(in)
				if !d.Blocked {
					e.FinishTurn(h, TurnOutcome{
						Now: in.Now, Delivered: i%5 != 0, HasUsage: true, StatusCode: 200,
						PromptTokens: 1800, CachedTokens: 0, CompletionTokens: 3500, ReasoningTokens: 2500,
					})
				}
				if i == 40 && id == 0 {
					_ = e.StatsSnapshot(in.Now)
				}
				if i == 60 && id == 1 {
					e.ReleaseQuarantines()
				}
			}
		}(g)
	}
	wg.Wait()
	snap := e.StatsSnapshot(testTime.Add(10 * time.Second))
	require.Greater(t, snap.TotalChecked, int64(0))
}

func TestTieredAndSoftRefusal200Policies(t *testing.T) {
	t.Run("tiered returns 429 on first/gray prompt blocks and 200 soft refusal on high-confidence blocks", func(t *testing.T) {
		cfg := blockConfig()
		cfg.BlockAction = BlockActionTiered
		cfg.SoftRefusalMessage = "Automated policy refusal."
		cfg.SoftRefusalMinRepeat = 3
		e := NewEngine(cfg)

		// 1. Known harvester UA (including newly added aisix/) -> immediate 200 soft refusal.
		dHarv := e.Evaluate(requestFor("aisix/dev+sha-e1a3277", "172.69.40.140", "Solve problem A"))
		require.True(t, dHarv.Blocked)
		require.True(t, dHarv.SoftRefusal)
		require.Equal(t, "Automated policy refusal.", dHarv.SoftRefusalMessage)

		// 2. Prompt duplicate: initial trigger + hits 1..2 stay 429; hit #3 upgrades to 200 soft refusal.
		prompt := strings.Repeat("Explain the thermodynamics of supercritical carbon dioxide turbines in detail. ", 4)
		in := requestFor("Go-http-client/2.0", "172.69.40.140", prompt)
		in.APIKeyID = 9
		dTrig := triggerRollout(t, e, in)
		require.True(t, dTrig.Blocked)
		require.Equal(t, "prompt", dTrig.QuarantineScope)
		require.False(t, dTrig.SoftRefusal, "initial prompt quarantine trigger stays 429")

		for hit := 1; hit < cfg.SoftRefusalMinRepeat; hit++ {
			dRep, _ := e.BeginTurn(in)
			require.True(t, dRep.Blocked)
			require.False(t, dRep.SoftRefusal, "repeat hit %d below threshold stays 429", hit)
		}
		dSoft, _ := e.BeginTurn(in)
		require.True(t, dSoft.Blocked)
		require.True(t, dSoft.SoftRefusal, "repeat hit at SoftRefusalMinRepeat switches to 200 soft refusal")
		require.Equal(t, "Automated policy refusal.", dSoft.SoftRefusalMessage)

		// 3. Wave-1 in-flight stampede (unscoped) stays 429.
		stampedePrompt := strings.Repeat("Fresh wave-1 stampede prompt for testing in-flight rejection semantics. ", 4)
		var handles []TurnHandle
		var dStampede Decision
		for i := range 12 {
			req := requestFor("Go-http-client/2.0", fmt.Sprintf("172.69.40.%d", 10+i), stampedePrompt)
			req.APIKeyID = 9
			d, h := e.BeginTurn(req)
			if d.Blocked {
				dStampede = d
				break
			}
			handles = append(handles, h)
		}
		for _, h := range handles {
			e.FinishTurn(h, TurnOutcome{Now: testTime, Delivered: false, StatusCode: 503})
		}
		require.True(t, dStampede.Blocked)
		require.Empty(t, dStampede.QuarantineScope)
		require.False(t, dStampede.SoftRefusal, "Wave-1 in-flight stampede must stay 429")

		snap := e.StatsSnapshot(testTime)
		require.Equal(t, int64(2), snap.TotalSoftRefused)
		require.True(t, snap.RecentEvents[1].SoftRefusal || snap.RecentEvents[0].SoftRefusal)
	})

	t.Run("monitor probes and compaction never receive HTTP 200 soft refusal even in soft_refusal_200 mode", func(t *testing.T) {
		cfg := blockConfig()
		cfg.BlockAction = BlockActionSoftRefusal200
		cfg.DuplicateMinCount = 2
		e := NewEngine(cfg)

		// Newly added probe UAs pass within rate limit.
		probePrompt := strings.Repeat("Health check latency verification prompt across edge gateway nodes. ", 4)
		for _, ua := range []string{"PelicanWatch/1.0", "HeiHei-Guardian-IQ/1.0", "SevenAI-Gateway-Health-Probe", "ydw-group-keepalive"} {
			in := requestFor(ua, "172.69.40.140", probePrompt)
			in.APIKeyID = 5
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "known probe %s must pass", ua)
			e.FinishTurn(h, deliveredAt(testTime))
		}

		// Exceeding probe rate cap blocks with 429, NEVER 200 soft refusal.
		var blockedProbe Decision
		for i := range maxMonitorProbePerMin + 4 {
			in := requestFor("PelicanWatch/1.0", "172.69.40.140", probePrompt)
			in.APIKeyID = 6
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			if d.Blocked {
				blockedProbe = d
				break
			}
			e.FinishTurn(h, deliveredAt(in.Now))
		}
		require.True(t, blockedProbe.Blocked)
		require.False(t, blockedProbe.SoftRefusal, "monitor probes must NEVER receive HTTP 200 soft refusal")

		// Compaction request blocked by harvester UA still stays 429, NEVER 200 soft refusal.
		compactReq := requestFor("aisix/dev", "203.0.113.10", "compact history")
		compactReq.RequestClass = "compaction"
		dCompact := e.Evaluate(compactReq)
		require.True(t, dCompact.Blocked)
		require.False(t, dCompact.SoftRefusal, "compaction must NEVER receive HTTP 200 soft refusal")

		// Newly added interactive IDEs with tools or session are trusted.
		for _, ua := range []string{"orca_desktop/0.2.1", "codex_desktop/1.0", "omp/2.0", "cindy/1.0", "multica-agent-sdk/1.0"} {
			in := requestFor(ua, "203.0.113.11", probePrompt)
			in.HasTools = true
			in.HasSessionAnchor = true
			in.SessionID = "ide-sess"
			for range 4 {
				d, h := e.BeginTurn(in)
				require.False(t, d.Blocked, "IDE %s with tools/session must pass", ua)
				e.FinishTurn(h, deliveredAt(testTime))
			}
		}
	})
}

func TestActorPromptQuarantineEvictionPast64(t *testing.T) {
	cfg := blockConfig()
	cfg.DuplicateMinCount = 2
	cfg.KeyAggregateEnabled = false // isolate actor-shard quarantineRegistry
	e := NewEngine(cfg)

	const total = maxBlockedPrompts + 8
	for i := range total {
		prompt := strings.Repeat(fmt.Sprintf("Unique actor saturation prompt #%03d with diverse domain text. ", i), 4)
		in := requestFor("Go-http-client/2.0", "172.69.40.140", prompt)
		in.Now = testTime.Add(time.Duration(i) * time.Second)
		d1, h1 := e.BeginTurn(in)
		require.False(t, d1.Blocked, "first delivery of prompt #%d must pass", i)
		e.FinishTurn(h1, deliveredAt(in.Now))
		d, _ := e.BeginTurn(in)
		require.True(t, d.Blocked)
		require.Equal(t, "prompt", d.QuarantineScope, "prompt #%d must install quarantine via eviction rather than silent drop", i)
	}
	newestPrompt := strings.Repeat(fmt.Sprintf("Unique actor saturation prompt #%03d with diverse domain text. ", total-1), 4)
	check := requestFor("Go-http-client/2.0", "172.69.40.140", newestPrompt)
	check.Now = testTime.Add(time.Duration(total+1) * time.Second)
	d, _ := e.BeginTurn(check)
	require.True(t, d.Blocked)
	require.True(t, d.Quarantined)
	require.Equal(t, "prompt", d.QuarantineScope)
	require.Len(t, e.StatsSnapshot(check.Now).ActivePromptQuarantines, maxBlockedPrompts)
}

func TestCrossIPKeyUAStatelessEscalationAndSafety(t *testing.T) {
	topics := distinctTopicPrompts()

	t.Run("multi-IP bare-stateless scraper escalates per (key, ua) to stateless quarantine while preserving IDE tool/session turns", func(t *testing.T) {
		cfg := blockConfig()
		cfg.BlockAction = BlockActionTiered
		e := NewEngine(cfg)
		ips := []string{"172.69.40.10", "172.69.40.11", "172.69.40.12"}
		botUA := "codex_cli_rs/0.172.0 (Ubuntu 22.4.0; x86_64)"

		for i := range 5 {
			in := requestFor(botUA, ips[i%len(ips)], topics[i])
			in.APIKeyID = 2
			d := triggerRollout(t, e, in)
			require.True(t, d.Blocked)
			// One extra hit from another IP on the quarantined prompt so dupHits reaches >= 10 across >= 2 actors.
			in2 := in
			in2.ClientIP = ips[(i+1)%len(ips)]
			d2, _ := e.BeginTurn(in2)
			require.True(t, d2.Blocked)
		}

		// Brand-new bare-stateless prompt from a 4th unseen IP is blocked on Attempt #1 with 200 soft refusal.
		freshBare := requestFor(botUA, "172.69.40.99", "Brand new bare stateless prompt #6 from a fresh IP.")
		freshBare.APIKeyID = 2
		dFresh, _ := e.BeginTurn(freshBare)
		require.True(t, dFresh.Blocked)
		require.Equal(t, "stateless", dFresh.QuarantineScope)
		require.True(t, dFresh.SoftRefusal)
		require.Contains(t, dFresh.Signals, "stateless_quarantine_active")

		// Same key + SAME UA with tools OR session OR multi-turn STILL PASSES!
		withTools := freshBare
		withTools.HasTools = true
		require.False(t, e.Evaluate(withTools).Blocked)

		withSession := freshBare
		withSession.HasSessionAnchor = true
		withSession.SessionID = "real-cli-session"
		require.False(t, e.Evaluate(withSession).Blocked)

		// Different OS/version of codex_cli_rs on the same key is completely unaffected.
		otherOS := freshBare
		otherOS.UserAgent = "codex_cli_rs/0.172.0 (Mac OS 15.4.0; arm64)"
		require.False(t, e.Evaluate(otherOS).Blocked)
	})

	t.Run("gateway UA and browsers never escalate to cross-IP key+UA stateless quarantine", func(t *testing.T) {
		ips := []string{"172.69.40.10", "172.69.40.11", "172.69.40.12"}
		for _, ua := range []string{"Go-http-client/2.0", "Mozilla/5.0"} {
			e := NewEngine(blockConfig())
			for i := range 6 {
				in := requestFor(ua, ips[i%len(ips)], topics[i])
				in.APIKeyID = 2
				_ = triggerRollout(t, e, in)
				in2 := in
				in2.ClientIP = ips[(i+1)%len(ips)]
				_, _ = e.BeginTurn(in2)
			}
			fresh := requestFor(ua, "172.69.40.99", "Legitimate fresh human prompt behind shared gateway or browser.")
			fresh.APIKeyID = 2
			require.False(t, e.Evaluate(fresh).Blocked, "UA %s must never escalate to key+UA stateless quarantine", ua)
		}
	})
}

func TestSpoofedBrowserOneShotCacheKeyAndStatelessProfileShield(t *testing.T) {
	const chrome131 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	t.Run("catches Chrome/131 one-shot prompt_cache_key zero-effort scraping even behind 172.17.0.1 with ActorQuarantineEnabled=false", func(t *testing.T) {
		cfg := blockConfig()
		cfg.BlockAction = BlockActionTiered
		cfg.ActorQuarantineEnabled = false
		e := NewEngine(cfg)

		for i := range 20 {
			prompt := fmt.Sprintf("Unique scraping task #%02d: %s", i, strings.Repeat("extract full structured reasoning ", 8))
			in := requestFor(chrome131, "172.17.0.1", prompt)
			in.APIKeyID = 7
			in.APIKeyName = "ultrafast"
			in.Model = "gpt-6.2-sol"
			in.MessageCount = 2
			in.SessionID = fmt.Sprintf("rand-pck-%03d", i)
			in.HasSessionAnchor = true
			in.SessionFromCacheKeyOnly = true
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "warmup turn %d", i+1)
			cached := 0
			if i%5 == 0 {
				cached = 12000 // 80% zero-cache matches live 78.4% profile
			}
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 18500, CachedTokens: cached, CompletionTokens: 1385, ReasoningTokens: 34,
			})
		}

		// Turn #21 triggers stateless_ua_profile_scraping and installs a stateless quarantine with 200 soft refusal.
		probe := requestFor(chrome131, "172.17.0.1", "Unique scraping task #21: "+strings.Repeat("extract full structured reasoning ", 8))
		probe.APIKeyID = 7
		probe.APIKeyName = "ultrafast"
		probe.Model = "gpt-6.2-sol"
		probe.MessageCount = 2
		probe.SessionID = "rand-pck-021"
		probe.HasSessionAnchor = true
		probe.SessionFromCacheKeyOnly = true
		probe.Now = testTime.Add(25 * time.Second)
		d21, h21 := e.BeginTurn(probe)
		require.True(t, d21.Blocked)
		require.Empty(t, h21.ActorKey)
		require.Equal(t, "stateless", d21.QuarantineScope)
		require.True(t, d21.SoftRefusal)
		require.Contains(t, d21.Signals, "stateless_ua_profile_scraping")

		// Turn #22 with brand-new prompt & brand-new random prompt_cache_key hits active stateless quarantine directly.
		probe22 := probe
		probe22.PromptText = "Unique scraping task #22: " + strings.Repeat("completely different topic payload ", 8)
		probe22.PromptBytes = len(probe22.PromptText)
		probe22.SessionID = "rand-pck-022"
		d22, _ := e.BeginTurn(probe22)
		require.True(t, d22.Blocked && d22.Quarantined && d22.SoftRefusal)
		require.Equal(t, "stateless", d22.QuarantineScope)
		require.Contains(t, d22.Signals, "stateless_quarantine_active")

		snap := e.StatsSnapshot(probe22.Now)
		require.NotEmpty(t, snap.ActiveStatelessQuarantines)
		require.Equal(t, int64(2), snap.TotalStatelessBlocked)

		// Zero false positives on the EXACT SAME Chrome/131 UA, key #7, and 172.17.0.1:
		withTools := probe22
		withTools.HasTools = true
		require.False(t, e.Evaluate(withTools).Blocked, "Chrome/131 agent with tools must pass")

		multiTurn := probe22
		multiTurn.MessageCount = 3
		multiTurn.HasAssistantTurn = true
		require.False(t, e.Evaluate(multiTurn).Blocked, "Chrome/131 multi-turn chat must pass")

		withToolOut := probe22
		withToolOut.HasToolOutputs = true
		require.False(t, e.Evaluate(withToolOut).Blocked, "Chrome/131 tool output turn must pass")

		strongSess := probe22
		strongSess.SessionFromCacheKeyOnly = false
		strongSess.SessionID = "hdr-session-real"
		require.False(t, e.Evaluate(strongSess).Blocked, "Chrome/131 real session header must pass")

		// Layer 0 static prompt_cache_key hardening: reusing a zero-cache weak
		// prompt_cache_key on a brand-new bare single-turn prompt MUST NOT bypass
		// protection, whereas a real multi-turn turn (HasAssistantTurn/MessageCount>=3)
		// or a strong session header passes cleanly.
		spoofedStaticCacheKey := probe22
		spoofedStaticCacheKey.SessionID = "rand-pck-001" // zero-cache weak key reused on a brand-new prompt
		require.True(t, e.Evaluate(spoofedStaticCacheKey).Blocked, "spoofed static zero-cache prompt_cache_key must NOT bypass stateless shield")

		reusedMultiTurnCacheKey := spoofedStaticCacheKey
		reusedMultiTurnCacheKey.MessageCount = 3
		reusedMultiTurnCacheKey.HasAssistantTurn = true
		require.False(t, e.Evaluate(reusedMultiTurnCacheKey).Blocked, "real multi-turn request with prompt_cache_key must pass")

		otherKey := probe22
		otherKey.APIKeyID = 8
		require.False(t, e.Evaluate(otherKey).Blocked, "other API key must be isolated")

		verified := probe22
		verified.VerifiedUserID = "tenant-42"
		require.False(t, e.Evaluate(verified).Blocked, "verified multi-tenant user must be isolated")
	})

	t.Run("catches Chrome/131 no-session no-effort scraping even without prompt_cache_key", func(t *testing.T) {
		cfg := blockConfig()
		cfg.BlockAction = BlockActionTiered
		cfg.ActorQuarantineEnabled = false
		e := NewEngine(cfg)

		for i := range 24 {
			in := requestFor(chrome131, "172.17.0.1", fmt.Sprintf("No-effort batch prompt #%02d with distinct domain context.", i))
			in.APIKeyID = 7
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "warmup %d", i+1)
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 16000, CachedTokens: 0, CompletionTokens: 1200, ReasoningTokens: 20,
			})
		}
		probe := requestFor(chrome131, "172.17.0.1", "No-effort batch prompt #25 brand new.")
		probe.APIKeyID = 7
		probe.Now = testTime.Add(30 * time.Second)
		d, _ := e.BeginTurn(probe)
		require.True(t, d.Blocked && d.SoftRefusal)
		require.Equal(t, "stateless", d.QuarantineScope)
		require.Contains(t, d.Signals, "stateless_ua_profile_scraping")
	})

	t.Run("Chrome/131 with one-shot prompt_cache_key no longer bypasses duplicate Best-of-N detection", func(t *testing.T) {
		e := NewEngine(blockConfig())
		samePrompt := strings.Repeat("Derive the complete symbolic solution and step-by-step proof for this problem. ", 4)
		for i := range 3 {
			in := requestFor(chrome131, "172.17.0.1", samePrompt)
			in.APIKeyID = 7
			in.SessionID = fmt.Sprintf("random-cache-key-%d", i)
			in.HasSessionAnchor = true
			in.SessionFromCacheKeyOnly = true
			d, h := e.BeginTurn(in)
			if i < 2 {
				require.False(t, d.Blocked, "copy %d", i+1)
				e.FinishTurn(h, deliveredAt(testTime))
			} else {
				require.True(t, d.Blocked, "copy #3 with random prompt_cache_key must not bypass duplicate detection")
				require.Contains(t, d.Signals, "parallel_duplicate_rollout")
			}
		}
	})

	t.Run("catches script SDK (python-requests) unique-prompt zero-cache scraping behind 172.17.0.1 with ActorQuarantineEnabled=false", func(t *testing.T) {
		cfg := blockConfig()
		cfg.BlockAction = BlockActionTiered
		cfg.ActorQuarantineEnabled = false
		e := NewEngine(cfg)

		for i := range 20 {
			in := requestFor("python-requests/2.34.2", "172.17.0.1", fmt.Sprintf("Unique dataset item #%02d for medium reasoning extraction.", i))
			in.APIKeyID = 1
			in.ReasoningEffort = "medium"
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "warmup %d", i+1)
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 7600, CachedTokens: 0, CompletionTokens: 1352, ReasoningTokens: 570,
			})
		}
		probe := requestFor("python-requests/2.34.2", "172.17.0.1", "Unique dataset item #21 never seen before.")
		probe.APIKeyID = 1
		probe.ReasoningEffort = "medium"
		probe.Now = testTime.Add(25 * time.Second)
		d, _ := e.BeginTurn(probe)
		require.True(t, d.Blocked && d.SoftRefusal)
		require.Equal(t, "stateless", d.QuarantineScope)
		require.Contains(t, d.Signals, "stateless_ua_profile_scraping")

		// Same python-requests with tools or real session still passes.
		withTools := probe
		withTools.HasTools = true
		require.False(t, e.Evaluate(withTools).Blocked)
	})

	t.Run("zero false positives on cached browsers, short Q&A, medium-effort browsers without cache_key spoof, gateways, and real IDEs", func(t *testing.T) {
		cases := []struct {
			name   string
			ua     string
			effort string
			cached func(i int) int
			outTok int
			reas   int
		}{
			{"cached Chrome/131 (50% cache hit)", chrome131, "", func(i int) int {
				if i%2 == 0 {
					return 12000
				}
				return 0
			}, 1500, 0},
			{"short-reply Chrome/131", chrome131, "", func(int) int { return 0 }, 400, 0},
			{"medium-effort Chrome/131 without cache_key spoof", chrome131, "medium", func(int) int { return 0 }, 1400, 100},
			{"shared gateway Go-http-client", "Go-http-client/1.1", "", func(int) int { return 0 }, 2000, 600},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := blockConfig()
				cfg.ActorQuarantineEnabled = false
				e := NewEngine(cfg)
				for i := range 30 {
					in := requestFor(tc.ua, "172.17.0.1", fmt.Sprintf("Normal traffic prompt #%02d", i))
					in.APIKeyID = 7
					in.ReasoningEffort = tc.effort
					in.Now = testTime.Add(time.Duration(i) * time.Second)
					d, h := e.BeginTurn(in)
					require.False(t, d.Blocked, "turn %d must never false-positive", i+1)
					e.FinishTurn(h, TurnOutcome{
						Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
						PromptTokens: 16000, CachedTokens: tc.cached(i), CompletionTokens: tc.outTok, ReasoningTokens: tc.reas,
					})
				}
			})
		}

		// Spoofed tool-less codex_cli_rs with random cache_keys is caught, while real tool-using codex_cli_rs still passes.
		cfg := blockConfig()
		cfg.BlockAction = BlockActionTiered
		cfg.ActorQuarantineEnabled = false
		e := NewEngine(cfg)
		cliUA := "codex_cli_rs/0.172.0 (Ubuntu 22.4.0; x86_64) xterm-256color"
		for i := range 24 {
			in := requestFor(cliUA, "172.17.0.1", fmt.Sprintf("Spoofed CLI scrape #%02d", i))
			in.APIKeyID = 7
			in.SessionID = fmt.Sprintf("spoof-cli-pck-%02d", i)
			in.HasSessionAnchor = true
			in.SessionFromCacheKeyOnly = true
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "warmup %d", i+1)
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 20000, CachedTokens: 0, CompletionTokens: 1300, ReasoningTokens: 40,
			})
		}
		spoofProbe := requestFor(cliUA, "172.17.0.1", "Spoofed CLI scrape #25")
		spoofProbe.APIKeyID = 7
		spoofProbe.SessionID = "spoof-cli-pck-25"
		spoofProbe.HasSessionAnchor = true
		spoofProbe.SessionFromCacheKeyOnly = true
		spoofProbe.Now = testTime.Add(30 * time.Second)
		dSpoof, _ := e.BeginTurn(spoofProbe)
		require.True(t, dSpoof.Blocked && dSpoof.SoftRefusal)
		require.Equal(t, "stateless", dSpoof.QuarantineScope)

		realCLI := spoofProbe
		realCLI.HasTools = true
		require.False(t, e.Evaluate(realCLI).Blocked, "real codex_cli_rs with tools must never be blocked")
	})
}
