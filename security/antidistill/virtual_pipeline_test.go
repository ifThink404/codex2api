package antidistill

import (
	"fmt"
	"math/bits"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestLayer0NormalizersDeterminismZeroAllocAndExemptions(t *testing.T) {
	t.Run("SkeletonBuilder strips dynamic salts across arbitrary chunk splits with zero allocs", func(t *testing.T) {
		base := strings.Repeat("You are a rigorous mathematical reasoning assistant. Solve every problem carefully and present complete derivations. ", 12)
		s1 := base + " request_id: 550e8400-e29b-41d4-a716-446655440000 timestamp: 2026-11-27T14:22:10Z nonce: abc991 hash 0123456789abcdef0123 9876543210"
		s2 := base + " request_id: 123e4567-e89b-12d3-a456-426614174000 timestamp: 2026-11-28T09:00:01Z nonce: xyz777 hash fedcba9876543210fedc 1234567890"

		var b1, b2 SkeletonBuilder
		b1.Init()
		b2.Init()
		b1.WriteFieldTag("s")
		_, _ = b1.Write([]byte(s1))
		h1, sim1, sb1, st1, g1, o1 := b1.Finalize()

		b2.WriteFieldTag("s")
		raw2 := []byte(s2)
		for off := 0; off < len(raw2); off += 3 {
			_, _ = b2.Write(raw2[off:min(off+3, len(raw2))])
		}
		h2, sim2, sb2, st2, g2, o2 := b2.Finalize()

		require.False(t, g1 || g2 || o1 || o2)
		require.Equal(t, h1, h2, "skeleton hash must match despite different UUID/timestamp/nonce/hex/decimal salts")
		require.Equal(t, sim1, sim2)
		require.GreaterOrEqual(t, sb1, uint32(1024))
		require.Equal(t, sb1, sb2)
		require.GreaterOrEqual(t, st1, uint32(32))
		require.Equal(t, st1, st2)

		// Generic chat UI system prompts must be exempted.
		for _, generic := range []string{"You are a helpful assistant.", "你是一个乐于助人的助手"} {
			b1.Reset()
			b1.WriteFieldTag("s")
			_, _ = b1.Write([]byte(generic))
			gh, _, _, _, isGen, _ := b1.Finalize()
			require.True(t, isGen, generic)
			require.Equal(t, [16]byte{}, gh)
		}

		// Zero heap allocations after Init().
		raw1 := []byte(s1)
		allocs := testing.AllocsPerRun(50, func() {
			b1.Reset()
			b1.WriteFieldTag("s")
			_, _ = b1.Write(raw1)
			_, _, _, _, _, _ = b1.Finalize()
		})
		require.Zero(t, allocs, "SkeletonBuilder must allocate 0 times per run")
	})

	t.Run("WrapperBuilder captures true 10KiB tail, enforces 2-family and code-fence/diff vetoes with zero allocs", func(t *testing.T) {
		head := "### Instruction\nBelow is an instruction that describes a task. Carefully analyze the following multiple-choice benchmark problem and select the single best option.\n"
		midA := "<question>" + strings.Repeat("Compute the eigenvalue spectrum of the sparse symmetric tridiagonal operator under Dirichlet boundaries variant alpha. ", 60) + "</question>\n"
		midB := "<question>" + strings.Repeat("Evaluate the asymptotic convergence rate of stochastic gradient descent on non-convex quadratic manifolds variant beta. ", 60) + "</question>\n"
		tail1 := "\nA. First candidate expression\nB. Second candidate expression\nC. Third candidate expression\nD. Fourth candidate expression\nLet's think step by step and put your final answer inside \\boxed{}."
		tail2 := "\nA. First candidate expression\nB. Second candidate expression\nC. Third candidate expression\nD. Fourth candidate expression\nLet's think step by step and return a completely different trailer marker."

		pA := []byte(head + midA + tail1)
		pB := []byte(head + midB + tail1)
		pDiffTail := []byte(head + midA + tail2)
		require.Greater(t, len(pA), 7000, "test prompt must exceed legacy 4 KiB sample cap")

		var wb WrapperBuilder
		wb.Init()
		for off := 0; off < len(pA); off += 7 {
			_, _ = wb.Write(pA[off:min(off+7, len(pA))])
		}
		rA := wb.Finalize()
		require.True(t, rA.Eligible)
		require.Zero(t, rA.VetoMask)
		require.GreaterOrEqual(t, rA.FamilyCount, uint8(3))

		wb.Reset()
		_, _ = wb.Write(pB)
		rB := wb.Finalize()
		require.True(t, rB.Eligible)
		require.Equal(t, rA.Hash, rB.Hash, "same wrapper with distinct 7 KiB middle bodies must share wrapper hash")
		require.NotEqual(t, rA.MiddleDigest, rB.MiddleDigest, "middle digests must differ")

		wb.Reset()
		_, _ = wb.Write(pDiffTail)
		rDiff := wb.Finalize()
		require.True(t, rDiff.Eligible)
		require.NotEqual(t, rA.Hash, rDiff.Hash, "different true tails past 4 KiB must produce distinct wrapper hashes")

		// Code fence / diff / stack trace hard veto
		codePrompt := []byte(head + "```python\ndef solve():\n    return 42\n```\n" + midA + tail1)
		wb.Reset()
		_, _ = wb.Write(codePrompt)
		rCode := wb.Finalize()
		require.NotZero(t, rCode.VetoMask&WrapperVetoCodeFence)

		diffPrompt := []byte(head + "diff --git a/main.go b/main.go\n@@ -1,3 +1,3 @@\n" + midA + tail1)
		wb.Reset()
		_, _ = wb.Write(diffPrompt)
		rDiffVeto := wb.Finalize()
		require.NotZero(t, rDiffVeto.VetoMask&WrapperVetoDiff)

		allocs := testing.AllocsPerRun(50, func() {
			wb.Reset()
			_, _ = wb.Write(pA)
			_ = wb.Finalize()
		})
		require.Zero(t, allocs, "WrapperBuilder must allocate 0 times per run")
	})

	t.Run("SaltResistantSimHashBuilder resists UUID/hex/number salts across 1-byte UTF-8 chunks with zero allocs", func(t *testing.T) {
		core := "Derive the closed-form solution for the coupled differential system and verify boundary stability conditions 中文边界条件推导过程 " +
			strings.Repeat("Analyze every convergence step carefully with rigorous algebraic justification. ", 4)
		saltedA := core + " 550e8400-e29b-41d4-a716-446655440000 0123456789abcdef9988 991122334455"
		saltedB := core + " 123e4567-e89b-12d3-a456-426614174000 fedcba98765432101122 112233445566"

		simCore, bytesCore, tokCore := SaltResistantPromptSimHash(core)
		simA, bytesA, tokA := SaltResistantPromptSimHash(saltedA)
		simB, bytesB, tokB := SaltResistantPromptSimHash(saltedB)
		require.NotZero(t, simCore)
		require.Equal(t, simCore, simA)
		require.Equal(t, simCore, simB)
		require.Equal(t, bytesCore, bytesA)
		require.Equal(t, bytesCore, bytesB)
		require.Equal(t, tokCore, tokA)
		require.Equal(t, tokCore, tokB)

		// 1-byte split determinism across multi-byte UTF-8 CJK + UUID boundary
		raw := []byte(saltedA)
		var sb SaltResistantSimHashBuilder
		for i := range raw {
			_, _ = sb.Write(raw[i : i+1])
		}
		sb.Separate()
		require.Equal(t, simA, sb.Sum64())
		require.Zero(t, bits.OnesCount64(simA^sb.Sum64()))

		allocs := testing.AllocsPerRun(50, func() {
			sb.Reset()
			_, _ = sb.Write(raw)
			_ = sb.Sum64()
		})
		require.Zero(t, allocs, "SaltResistantSimHashBuilder must allocate 0 times per run")
	})
}

func TestLayer0TenantIsolationBucketsAndStaticCacheKey(t *testing.T) {
	t.Run("verified tenant never pollutes anonymous uaProfile/templates/pipelines or probe quota", func(t *testing.T) {
		cfg := blockConfig()
		cfg.BlockAction = BlockActionSoftRefusal200
		cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
		e := NewEngine(cfg)

		chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
		// 6 verified tenants each complete 5 heavy zero-cache turns (30 total > UA profile/template threshold,
		// while each individual verified actor stays below per-actor burst/outcome thresholds).
		for i := range 30 {
			in := requestFor(chrome, "172.17.0.1", fmt.Sprintf("Verified tenant question #%02d with unique topic.", i))
			in.APIKeyID = 7
			in.VerifiedUserID = fmt.Sprintf("verified-tenant-%d", i%6)
			in.UserIDVerified = true
			in.SystemPromptHash = "custom-sys-hash"
			in.SystemPromptBytes = 1500
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "verified tenant turn %d", i+1)
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 4000, CachedTokens: 0, CompletionTokens: 2600, ReasoningTokens: 900,
			})
		}

		// Anonymous caller with exact same key/IP/UA/system must have ZERO inherited UA/template evidence.
		anon := requestFor(chrome, "172.17.0.1", "Brand new anonymous question with no prior anonymous turns.")
		anon.APIKeyID = 7
		anon.SystemPromptHash = "custom-sys-hash"
		anon.SystemPromptBytes = 1500
		anon.Now = testTime.Add(40 * time.Second)
		dAnon, _ := e.BeginTurn(anon)
		require.False(t, dAnon.Blocked, "verified tenant completions must NEVER contaminate anonymous UA/template state")

		// Verified monitor probe quota must be isolated from anonymous probe quota.
		for i := range maxMonitorProbePerMin + 3 {
			vp := requestFor("sub2api-probe/1.0", "172.17.0.1", "ping")
			vp.APIKeyID = 7
			vp.VerifiedUserID = "verified-tenant-A"
			vp.UserIDVerified = true
			vp.Now = testTime.Add(time.Duration(i) * time.Second)
			e.BeginTurn(vp)
		}
		anonProbe := requestFor("sub2api-probe/1.0", "172.17.0.1", "ping")
		anonProbe.APIKeyID = 7
		anonProbe.Now = testTime.Add(2 * time.Second)
		dProbe, _ := e.BeginTurn(anonProbe)
		require.False(t, dProbe.Flagged, "verified probe quota must NEVER exhaust anonymous probe quota")
	})

	t.Run("static prompt_cache_key does not suppress Best-of-N duplicates; explicit cache hit protects exact retry", func(t *testing.T) {
		cfg := blockConfig()
		cfg.BlockAction = BlockActionSoftRefusal200
		cfg.DuplicateMinCount = 2
		e := NewEngine(cfg)

		prompt := strings.Repeat("Explain the formal proof of Godel completeness with step by step lemma breakdown. ", 4)
		// Two rollouts with the SAME weak static prompt_cache_key and zero cache hits MUST trigger duplicate block.
		in1 := requestFor("Go-http-client/1.1", "162.35.19.178", prompt)
		in1.APIKeyID = 7
		in1.SessionID = "static-spoof-key"
		in1.HasSessionAnchor = true
		in1.SessionFromCacheKeyOnly = true
		in1.Now = testTime
		d1, h1 := e.BeginTurn(in1)
		require.False(t, d1.Blocked)
		e.FinishTurn(h1, TurnOutcome{Now: testTime, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 2000, CachedTokens: 0, CompletionTokens: 1200})

		in2 := in1
		in2.Now = testTime.Add(time.Second)
		d2, _ := e.BeginTurn(in2)
		require.True(t, d2.Blocked && d2.SoftRefusal, "static zero-cache prompt_cache_key must NOT suppress duplicate detection")

		// Now test explicit upstream CachedTokens > 0 proof protecting an exact same-prompt retry.
		promptHit := strings.Repeat("Reconcile the quarterly treasury ledger variance report with full audit references. ", 4)
		hit1 := requestFor("Go-http-client/1.1", "162.35.19.178", promptHit)
		hit1.APIKeyID = 7
		hit1.SessionID = "real-cached-key"
		hit1.HasSessionAnchor = true
		hit1.SessionFromCacheKeyOnly = true
		hit1.Now = testTime.Add(5 * time.Second)
		dh1, hh1 := e.BeginTurn(hit1)
		require.False(t, dh1.Blocked)
		e.FinishTurn(hh1, TurnOutcome{Now: hit1.Now, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 4000, CachedTokens: 3200, CompletionTokens: 300})

		hitRetry := hit1
		hitRetry.Now = testTime.Add(6 * time.Second)
		dh2, _ := e.BeginTurn(hitRetry)
		require.False(t, dh2.Blocked, "exact retry with proven upstream CachedTokens > 0 must pass")
	})

	t.Run("3-bucket input classification and CacheReadUnknown protection", func(t *testing.T) {
		require.Equal(t, bucketUnknown, classifyInput(0, 1024))
		require.Equal(t, bucketShort, classifyInput(800, 1024))
		require.Equal(t, bucketMid, classifyInput(801, 1024))
		require.Equal(t, bucketMid, classifyInput(1023, 1024))
		require.Equal(t, bucketEligible, classifyInput(1024, 1024))
		require.Equal(t, bucketEligible, classifyInput(128, 128))
		require.Equal(t, bucketMid, classifyInput(1500, 2048))

		cfg := blockConfig()
		cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
		e := NewEngine(cfg)

		// 30 deliveries with CacheReadUnknown=true must NEVER be counted as eligibleZero or trigger pipeline block.
		sys := strings.Repeat("Solve each graduate physics derivation step by step with complete notation and proof. ", 16)
		var sb SkeletonBuilder
		sb.Init()
		sb.WriteFieldTag("s")
		_, _ = sb.Write([]byte(sys))
		sh, ssim, sbytes, stoks, _, _ := sb.Finalize()

		for i := range 30 {
			in := requestFor("Go-http-client/1.1", "162.35.19.178", fmt.Sprintf("Physics problem #%02d unique statement with enough text.", i))
			in.APIKeyID = 7
			in.SystemSkeletonHash = sh
			in.SystemSimHash = ssim
			in.SystemStableBytes = sbytes
			in.SystemStableTokens = stoks
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked)
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, CacheReadUnknown: true, StatusCode: 200,
				PromptTokens: 4000, CachedTokens: 0, CompletionTokens: 3000, ReasoningTokens: 1200,
			})
		}
		snap := e.StatsSnapshot(testTime.Add(35 * time.Second))
		require.Equal(t, int64(30), snap.VirtualPipelines.BucketUnknownCache)
		require.Zero(t, snap.VirtualPipelines.BucketEligibleZero)
		require.Zero(t, snap.VirtualPipelines.TotalPipelineBlocked)
		require.Len(t, snap.KeyAggregates, 1)
		require.Zero(t, snap.KeyAggregates[0].Short.EligibleZeroCacheCount, "CacheReadUnknown outcomes must not inflate KeyAggregateWindow.EligibleZeroCacheCount")
		require.Zero(t, snap.KeyAggregates[0].Medium.EligibleZeroCacheCount)
	})

	t.Run("verified tenant and non-key-aggregate exact cache-hit retry stay protected, and anonymous proven retry bypasses bareStateless quarantine", func(t *testing.T) {
		// 1. Verified tenant (keySharedActive == false) with weak prompt_cache_key and real cache hits
		cfg := blockConfig()
		cfg.DuplicateMinCount = 2
		cfg.VirtualPipelineMode = VirtualPipelineModeShadow
		e := NewEngine(cfg)

		prompt := strings.Repeat("Summarize the financial compliance audit report and verify every ledger item carefully. ", 4)
		for i := range 3 {
			in := requestFor("Go-http-client/1.1", "172.17.0.1", prompt)
			in.APIKeyID = 7
			in.VerifiedUserID = "verified-u-42"
			in.UserIDVerified = true
			in.SessionID = "weak-cache-key-v42"
			in.HasSessionAnchor = true
			in.SessionFromCacheKeyOnly = true
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "verified tenant real cache-hit retry #%d must not be blocked", i+1)
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 4000, CachedTokens: 3200, CompletionTokens: 300,
			})
		}

		// 2. Same protection works when KeyAggregateEnabled == false
		cfgNoKey := cfg
		cfgNoKey.KeyAggregateEnabled = false
		eNoKey := NewEngine(cfgNoKey)
		for i := range 3 {
			in := requestFor("python-httpx/0.27", "203.0.113.10", prompt)
			in.APIKeyID = 7
			in.SessionID = "weak-cache-key-local"
			in.HasSessionAnchor = true
			in.SessionFromCacheKeyOnly = true
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := eNoKey.BeginTurn(in)
			require.False(t, d.Blocked, "non-key-aggregate exact cache-hit retry #%d must not be blocked", i+1)
			eNoKey.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 4000, CachedTokens: 3200, CompletionTokens: 300,
			})
		}

		// 3. Anonymous proven exact cache-hit retry bypasses active bareStateless pipeline quarantine,
		// while a DIFFERENT prompt sharing the exact same static prompt_cache_key is still blocked.
		cfgEnf := blockConfig()
		cfgEnf.BlockAction = BlockActionSoftRefusal200
		cfgEnf.VirtualPipelineMode = VirtualPipelineModeEnforce
		eEnf := NewEngine(cfgEnf)

		var wrapHash [16]byte
		copy(wrapHash[:], []byte("retry-wrapper-01"))
		for i := range 24 {
			in := requestFor("Go-http-client/1.1", "162.35.19.178", fmt.Sprintf("Wrapper question #%02d", i))
			in.APIKeyID = 7
			in.Model = "gpt-6.2-sol"
			in.UserWrapperEligible = true
			in.UserWrapperHash = wrapHash
			in.UserWrapperMask = WrapperFamilyMCQ | WrapperFamilyAnswerSlot
			in.UserWrapperFamilyCount = 2
			in.UserWrapperMiddleDigest = [12]byte{byte(i + 1), 0x11, 0x22}
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			_, h := eEnf.BeginTurn(in)
			eEnf.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 2400, CachedTokens: 0, CompletionTokens: 2300, ReasoningTokens: 900,
			})
		}
		// Record a real positive cache hit on a distinct prompt with a weak cache key BEFORE quarantine triggers.
		cachedPrompt := strings.Repeat("Cached production prompt with real upstream prefix hit and stable structure. ", 4)
		cpReq := requestFor("Go-http-client/1.1", "162.35.19.178", cachedPrompt)
		cpReq.APIKeyID = 7
		cpReq.Model = "gpt-6.2-sol"
		cpReq.SessionID = "shared-weak-key"
		cpReq.HasSessionAnchor = true
		cpReq.SessionFromCacheKeyOnly = true
		cpReq.Now = testTime.Add(25 * time.Second)
		_, hCP := eEnf.BeginTurn(cpReq)
		eEnf.FinishTurn(hCP, TurnOutcome{
			Now: cpReq.Now, Delivered: true, HasUsage: true, StatusCode: 200,
			PromptTokens: 4000, CachedTokens: 3500, CompletionTokens: 200,
		})

		// Trigger active pipeline quarantine on wrapHash.
		trig := requestFor("Go-http-client/1.1", "162.35.19.178", "Trigger wrapper quarantine #25")
		trig.APIKeyID = 7
		trig.Model = "gpt-6.2-sol"
		trig.UserWrapperEligible = true
		trig.UserWrapperHash = wrapHash
		trig.UserWrapperMask = WrapperFamilyMCQ | WrapperFamilyAnswerSlot
		trig.UserWrapperFamilyCount = 2
		trig.UserWrapperMiddleDigest = [12]byte{99, 0x11, 0x22}
		trig.Now = testTime.Add(26 * time.Second)
		dTrig, _ := eEnf.BeginTurn(trig)
		require.True(t, dTrig.Blocked && dTrig.QuarantineScope == "pipeline")

		// Exact retry of the proven cachedPrompt (even if it carried wrapHash!) must NOT hit bareStateless pipeline quarantine.
		cpRetry := cpReq
		cpRetry.UserWrapperEligible = true
		cpRetry.UserWrapperHash = wrapHash
		cpRetry.UserWrapperMask = WrapperFamilyMCQ | WrapperFamilyAnswerSlot
		cpRetry.UserWrapperFamilyCount = 2
		cpRetry.Now = testTime.Add(27 * time.Second)
		dRetry, _ := eEnf.BeginTurn(cpRetry)
		require.False(t, dRetry.Blocked, "proven exact cache-hit retry must bypass bareStateless pipeline quarantine")
		require.False(t, dRetry.BareStateless)

		// A DIFFERENT prompt reusing the exact same static prompt_cache_key MUST still be blocked by pipeline quarantine!
		otherWithSameCK := trig
		otherWithSameCK.PromptText = "Unrelated prompt trying to spoof shared-weak-key"
		otherWithSameCK.SessionID = "shared-weak-key"
		otherWithSameCK.HasSessionAnchor = true
		otherWithSameCK.SessionFromCacheKeyOnly = true
		otherWithSameCK.Now = testTime.Add(28 * time.Second)
		dOther, _ := eEnf.BeginTurn(otherWithSameCK)
		require.True(t, dOther.Blocked, "unrelated prompt sharing static prompt_cache_key must NOT inherit retry immunity")
	})

	t.Run("hot config update does not orphan in-flight cross-IP events or wipe UA/template quarantines on VP mode toggle", func(t *testing.T) {
		cfg := blockConfig()
		cfg.DuplicateMinCount = 2
		cfg.VirtualPipelineMode = VirtualPipelineModeShadow
		e := NewEngine(cfg)

		prompt := strings.Repeat("Analyze distributed consensus liveness guarantees across partial synchrony epochs. ", 4)
		// Start an in-flight cross-IP turn BEFORE hot config update.
		in1 := requestFor("Go-http-client/1.1", "162.35.19.1", prompt)
		in1.APIKeyID = 7
		in1.Now = testTime
		d1, h1 := e.BeginTurn(in1)
		require.False(t, d1.Blocked)

		// Install an active template quarantine before toggling VirtualPipelineMode.
		sys := "tpl-preserve-test"
		for i := range 12 {
			ti := requestFor("Go-http-client/1.1", "162.35.19.2", fmt.Sprintf("CoT template question #%02d", i))
			ti.APIKeyID = 7
			ti.SystemPromptHash = sys
			ti.SystemPromptBytes = 1500
			ti.ReasoningEffort = "high"
			ti.Now = testTime.Add(time.Duration(i) * time.Second)
			_, ht := e.BeginTurn(ti)
			e.FinishTurn(ht, TurnOutcome{
				Now: ti.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 2000, CachedTokens: 0, CompletionTokens: 3200, ReasoningTokens: 1600,
			})
		}
		trigTpl := requestFor("Go-http-client/1.1", "162.35.19.3", "CoT template trigger #13")
		trigTpl.APIKeyID = 7
		trigTpl.SystemPromptHash = sys
		trigTpl.SystemPromptBytes = 1500
		trigTpl.ReasoningEffort = "high"
		trigTpl.Now = testTime.Add(15 * time.Second)
		dTpl, _ := e.BeginTurn(trigTpl)
		require.True(t, dTpl.Blocked && dTpl.QuarantineScope == "template")

		// Hot-update VirtualPipelineMode (shadow -> enforce) AND CacheEligibleMinTokens:
		// 1) Toggle VP mode shadow -> enforce must preserve existing template quarantine!
		cfgEnf := cfg
		cfgEnf.VirtualPipelineMode = VirtualPipelineModeEnforce
		e.UpdateConfig(cfgEnf)

		checkTpl := trigTpl
		checkTpl.PromptText = "CoT template check after VP toggle"
		checkTpl.Now = testTime.Add(16 * time.Second)
		dTplAfter, _ := e.BeginTurn(checkTpl)
		require.True(t, dTplAfter.Blocked && dTplAfter.QuarantineScope == "template", "toggling VirtualPipelineMode must NOT wipe existing template quarantine")

		// 2) Now change CacheEligibleMinTokens and finalize the earlier in-flight cross-IP turn as DELIVERED.
		cfgFloor := cfgEnf
		cfgFloor.CacheEligibleMinTokens = 512
		e.UpdateConfig(cfgFloor)
		e.FinishTurn(h1, TurnOutcome{Now: testTime.Add(17 * time.Second), Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 1500, CachedTokens: 0, CompletionTokens: 200})

		// Second request from a different IP MUST see h1 as delivered (not orphaned in-flight) and block as duplicate!
		in2 := requestFor("Go-http-client/1.1", "162.35.19.9", prompt)
		in2.APIKeyID = 7
		in2.Now = testTime.Add(18 * time.Second)
		d2, _ := e.BeginTurn(in2)
		require.True(t, d2.Blocked, "in-flight cross-IP turn must still finalize cleanly after CacheEligibleMinTokens update")
	})
}

func TestLayer1VirtualPipelineDeMultiplexingShadowEnforceAndCrossKeyLSH(t *testing.T) {
	t.Run("Axis A nonce-injected system skeleton catches distiller behind blind relay with zero FP on other relay users", func(t *testing.T) {
		cfg := blockConfig()
		cfg.BlockAction = BlockActionSoftRefusal200
		cfg.VirtualPipelineMode = VirtualPipelineModeShadow
		e := NewEngine(cfg)

		var shadowMu sync.Mutex
		var shadowEvents []ShadowEvent
		e.SetShadowObserver(func(ev ShadowEvent) {
			shadowMu.Lock()
			shadowEvents = append(shadowEvents, ev)
			shadowMu.Unlock()
		})

		baseSys := strings.Repeat("You are an Olympiad theorem solver producing detailed chain-of-thought reasoning traces for every proof. ", 22)
		buildSys := func(i int) ([16]byte, uint64, uint32, uint32) {
			var sb SkeletonBuilder
			sb.Init()
			sb.WriteFieldTag("s")
			_, _ = sb.Write([]byte(fmt.Sprintf("%s request_id: %08x-e29b-41d4-a716-44665544%04x", baseSys, i+1, i+1)))
			h, sim, b, tok, _, _ := sb.Finalize()
			return h, sim, b, tok
		}

		// 24 distinct non-stream requests behind blind relay Go-http-client/1.1 + 162.35.19.178
		for i := range 24 {
			sh, ssim, sbytes, stoks := buildSys(i)
			in := requestFor("Go-http-client/1.1", "162.35.19.178", fmt.Sprintf("Unique olympiad question #%02d on number theory modular forms.", i))
			in.APIKeyID = 7
			in.Model = "gpt-6.2-sol"
			in.Endpoint = "/v1/chat/completions"
			in.Stream = false
			in.SystemPromptHash = fmt.Sprintf("varying-exact-hash-%02d", i) // exact system hash changes every turn due to nonce!
			in.SystemPromptBytes = 2300
			in.SystemSkeletonHash = sh
			in.SystemSimHash = ssim
			in.SystemStableBytes = sbytes
			in.SystemStableTokens = stoks
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "shadow mode must never block turn %d", i+1)
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 3200, CachedTokens: 0, CompletionTokens: 2400, ReasoningTokens: 900,
			})
		}

		// Turn 25 in shadow mode: not blocked, but shadow candidate recorded and ShadowEvent fired!
		sh25, ssim25, sb25, st25 := buildSys(25)
		probe := requestFor("Go-http-client/1.1", "162.35.19.178", "Unique olympiad question #25 on algebraic geometry.")
		probe.APIKeyID = 7
		probe.Model = "gpt-6.2-sol"
		probe.Endpoint = "/v1/chat/completions"
		probe.Stream = false
		probe.SystemPromptHash = "varying-exact-hash-25"
		probe.SystemPromptBytes = 2300
		probe.SystemSkeletonHash = sh25
		probe.SystemSimHash = ssim25
		probe.SystemStableBytes = sb25
		probe.SystemStableTokens = st25
		probe.Now = testTime.Add(25 * time.Second)
		dShadow, _ := e.BeginTurn(probe)
		require.False(t, dShadow.Blocked, "shadow mode must observe without blocking")
		require.Contains(t, dShadow.ShadowTag, "system_skeleton:")
		shadowMu.Lock()
		require.NotEmpty(t, shadowEvents)
		shadowMu.Unlock()

		// Now test enforce mode: blocks ONLY this distiller's virtual pipeline with HTTP 200 soft refusal!
		cfgEnforce := cfg
		cfgEnforce.VirtualPipelineMode = VirtualPipelineModeEnforce
		e2 := NewEngine(cfgEnforce)
		for i := range 24 {
			sh, ssim, sbytes, stoks := buildSys(i)
			in := requestFor("Go-http-client/1.1", "162.35.19.178", fmt.Sprintf("Unique olympiad question #%02d on number theory modular forms.", i))
			in.APIKeyID = 7
			in.Model = "gpt-6.2-sol"
			in.Endpoint = "/v1/chat/completions"
			in.Stream = false
			in.SystemPromptHash = fmt.Sprintf("varying-exact-hash-%02d", i)
			in.SystemPromptBytes = 2300
			in.SystemSkeletonHash = sh
			in.SystemSimHash = ssim
			in.SystemStableBytes = sbytes
			in.SystemStableTokens = stoks
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e2.BeginTurn(in)
			require.False(t, d.Blocked)
			e2.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 3200, CachedTokens: 0, CompletionTokens: 2400, ReasoningTokens: 900,
			})
		}
		dEnf, _ := e2.BeginTurn(probe)
		require.True(t, dEnf.Blocked && dEnf.SoftRefusal, "enforce mode must return HTTP 200 soft refusal on nonce-injected system skeleton")
		require.Equal(t, "pipeline", dEnf.QuarantineScope)
		require.Equal(t, "system_skeleton", dEnf.PipelineAxis)
		require.Contains(t, dEnf.Signals, "virtual_pipeline_scraping")

		// Turn 26 hits active pipeline quarantine with HTTP 200 soft refusal.
		probe26 := probe
		probe26.PromptText = "Unique olympiad question #26 on combinatorics."
		probe26.Now = testTime.Add(26 * time.Second)
		dEnf2, _ := e2.BeginTurn(probe26)
		require.True(t, dEnf2.Blocked && dEnf2.Quarantined && dEnf2.SoftRefusal)
		require.Contains(t, dEnf2.Signals, "virtual_pipeline_quarantine_active")

		// Innocent user on the EXACT SAME blind relay (key 7, IP 162.35.19.178, Go-http-client/1.1) passes 100%!
		innocent := requestFor("Go-http-client/1.1", "162.35.19.178", "Can you summarize my meeting notes from today?")
		innocent.APIKeyID = 7
		innocent.Model = "gpt-6.2-sol"
		innocent.Endpoint = "/v1/chat/completions"
		innocent.Now = testTime.Add(27 * time.Second)
		dInnocent, _ := e2.BeginTurn(innocent)
		require.False(t, dInnocent.Blocked, "innocent user sharing same relay key/IP/UA must NEVER be blocked")

		// Server-confirmed auto_review / interactive codex-auto-review route is strictly exempt from Layer 1 AND legacy template/UA profile rules.
		review := probe
		review.Model = "codex-auto-review"
		review.UserAgent = "codex_cli_rs/0.171.0"
		review.Now = testTime.Add(28 * time.Second)
		dReview, _ := e2.BeginTurn(review)
		require.False(t, dReview.Blocked, "interactive codex-auto-review must be exempt from Layer 1")

		// Mixed-traffic cache hit arriving from an in-flight turn immediately revokes active pipeline quarantine!
		// Start in-flight turns on a separate key/model, quarantine it, then finish them with CachedTokens > 0.
		eRev := NewEngine(cfgEnforce)
		sh0, ssim0, sb0, st0 := buildSys(0)
		inFlightHandles := make([]TurnHandle, 9)
		for i := range inFlightHandles {
			inFlight := probe
			inFlight.PromptText = fmt.Sprintf("In-flight turn #%d that will return a real cache hit", i)
			inFlight.PromptBytes = len(inFlight.PromptText)
			inFlight.SystemSkeletonHash, inFlight.SystemSimHash, inFlight.SystemStableBytes, inFlight.SystemStableTokens = sh0, ssim0, sb0, st0
			inFlight.Now = testTime
			_, inFlightHandles[i] = eRev.BeginTurn(inFlight)
		}
		for i := range 24 {
			sh, ssim, sbytes, stoks := buildSys(i + 1)
			in := probe
			in.PromptText = fmt.Sprintf("Zero cache turn #%02d", i)
			in.PromptBytes = len(in.PromptText)
			in.SystemPromptHash = fmt.Sprintf("rev-sys-%02d", i)
			in.SystemSkeletonHash, in.SystemSimHash, in.SystemStableBytes, in.SystemStableTokens = sh, ssim, sbytes, stoks
			in.Now = testTime.Add(time.Duration(i+1) * time.Second)
			_, h := eRev.BeginTurn(in)
			eRev.FinishTurn(h, TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 3200, CachedTokens: 0, CompletionTokens: 2400, ReasoningTokens: 900})
		}
		trigRev := probe
		trigRev.Now = testTime.Add(26 * time.Second)
		dRev1, _ := eRev.BeginTurn(trigRev)
		require.True(t, dRev1.Blocked && dRev1.QuarantineScope == "pipeline")
		// A single in-flight cache hit (1/25 = 4%) must NOT revoke active quarantine (P0-2 bypass fix).
		eRev.FinishTurn(inFlightHandles[0], TurnOutcome{Now: testTime.Add(27 * time.Second), Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 3200, CachedTokens: 1500, CompletionTokens: 300})
		afterSingleHit := probe
		afterSingleHit.PromptText = "New turn after single cache hit must remain blocked"
		afterSingleHit.Now = testTime.Add(28 * time.Second)
		dSingleHit, _ := eRev.BeginTurn(afterSingleHit)
		require.True(t, dSingleHit.Blocked, "single cache hit (4%) must NOT revoke active pipeline quarantine")

		// Delivering enough real cache hits to reach >=25% share (mixedVeto: 9/32 = 28%) MUST immediately revoke active quarantine.
		for i := 1; i < len(inFlightHandles); i++ {
			eRev.FinishTurn(inFlightHandles[i], TurnOutcome{Now: testTime.Add(time.Duration(28+i) * time.Second), Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 3200, CachedTokens: 1500, CompletionTokens: 300})
		}
		afterRev := probe
		afterRev.PromptText = "New turn after mixedVeto revoked quarantine"
		afterRev.Now = testTime.Add(40 * time.Second)
		dRev2, _ := eRev.BeginTurn(afterRev)
		require.False(t, dRev2.Blocked, "genuinely mixed cache hit share (mixedVeto >=25%) must immediately revoke active pipeline quarantine")
	})

	t.Run("blind-relay shared streaming chat preset, C+K extractor, current-request Axis B veto, Gate G unknown-cache isolation, and panic-safe observer", func(t *testing.T) {
		cfg := blockConfig()
		cfg.BlockAction = BlockActionSoftRefusal200
		cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
		e := NewEngine(cfg)

		// Panicking observer must never crash FinishTurn.
		e.SetShadowObserver(func(ShadowEvent) { panic("observer boom") })

		// 1. 30 innocent streaming users sharing the EXACT SAME 2.5 KiB client system prompt preset
		// on a blind relay must NEVER single-axis quarantine the 31st innocent user!
		sharedPreset := strings.Repeat("You are a helpful AI assistant integrated into a desktop chat workspace. Answer clearly in Markdown and cite assumptions. ", 22)
		var psb SkeletonBuilder
		psb.Init()
		psb.WriteFieldTag("s")
		_, _ = psb.Write([]byte(sharedPreset))
		psh, pssim, psbytes, pstoks, _, _ := psb.Finalize()
		require.GreaterOrEqual(t, psbytes, uint32(2048))

		for i := range 30 {
			in := requestFor("Go-http-client/1.1", "162.35.19.178", fmt.Sprintf("Normal streaming user question #%02d about cooking and travel.", i))
			in.APIKeyID = 11
			in.Model = "gpt-6.2-sol"
			in.Endpoint = "/v1/chat/completions"
			in.Stream = true
			in.SystemPromptHash = "shared-chat-preset-hash"
			in.SystemPromptBytes = len(sharedPreset)
			in.SystemSkeletonHash = psh
			in.SystemSimHash = pssim
			in.SystemStableBytes = psbytes
			in.SystemStableTokens = pstoks
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "shared streaming chat preset user #%d must NEVER be blocked", i+1)
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 1500, CachedTokens: 0, CompletionTokens: 2100, ReasoningTokens: 400,
			})
		}

		// 2. Single JSON schema + static prompt_cache_key (C+K composite) stays shadow-only even in enforce mode.
		var ckSchema [16]byte
		copy(ckSchema[:], []byte("invoice-schema-k"))
		for i := range 26 {
			in := requestFor("python-httpx/0.27", "172.17.0.1", fmt.Sprintf("Extract invoice fields for receipt #%02d", i))
			in.APIKeyID = 12
			in.Model = "gpt-6.1-sol"
			in.SessionID = "extractor-pinned-cache-key"
			in.HasSessionAnchor = true
			in.SessionFromCacheKeyOnly = true
			in.ResponseFormatKind = ResponseFormatCustomSchema
			in.ResponseFormatHash = ckSchema
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "C+K schema extractor turn #%d must stay shadow-only", i+1)
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 2200, CachedTokens: 0, CompletionTokens: 350, ReasoningTokens: 0,
			})
		}
		// Even with heavy output, C+K alone must NEVER self-enforce via axisComposite.
		for i := range 26 {
			in := requestFor("Go-http-client/1.1", "172.17.0.1", fmt.Sprintf("Heavy schema extraction doc #%02d", i))
			in.APIKeyID = 13
			in.Model = "gpt-6.1-sol"
			in.SessionID = "schema-static-ck"
			in.HasSessionAnchor = true
			in.SessionFromCacheKeyOnly = true
			in.ResponseFormatKind = ResponseFormatCustomSchema
			in.ResponseFormatHash = ckSchema
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "C+K composite alone must stay shadow-only on turn #%d", i+1)
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 2500, CachedTokens: 0, CompletionTokens: 2400, ReasoningTokens: 900,
			})
		}

		// 3. Current-request code-fence veto immediately protects against already-active Axis B quarantine,
		// AND first vetoed outcome on an empty ring is preserved (not cleared by prune).
		var vetoWrap [16]byte
		copy(vetoWrap[:], []byte("veto-wrapper-001"))
		for i := range 24 {
			in := requestFor("Go-http-client/1.1", "172.17.0.1", fmt.Sprintf("MCQ wrapper #%02d", i))
			in.APIKeyID = 14
			in.Model = "gpt-6.2-sol"
			in.UserWrapperEligible = true
			in.UserWrapperHash = vetoWrap
			in.UserWrapperMask = WrapperFamilyMCQ | WrapperFamilyAnswerSlot
			in.UserWrapperFamilyCount = 2
			in.UserWrapperMiddleDigest = [12]byte{byte(i + 1), 0x33, 0x44}
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			_, h := e.BeginTurn(in)
			e.FinishTurn(h, TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 2200, CachedTokens: 0, CompletionTokens: 2200, ReasoningTokens: 900})
		}
		// Trigger active quarantine on vetoWrap.
		trigV := requestFor("Go-http-client/1.1", "172.17.0.1", "Trigger vetoWrap quarantine")
		trigV.APIKeyID = 14
		trigV.Model = "gpt-6.2-sol"
		trigV.UserWrapperEligible = true
		trigV.UserWrapperHash = vetoWrap
		trigV.UserWrapperMask = WrapperFamilyMCQ | WrapperFamilyAnswerSlot
		trigV.UserWrapperFamilyCount = 2
		trigV.UserWrapperMiddleDigest = [12]byte{88, 0x33, 0x44}
		trigV.Now = testTime.Add(25 * time.Second)
		dTV, _ := e.BeginTurn(trigV)
		require.True(t, dTV.Blocked && dTV.QuarantineScope == "pipeline")

		// Incoming request carrying a code-fence veto MUST pass immediately despite active Axis B quarantine!
		codeReq := trigV
		codeReq.PromptText = "Debug this code snippet with wrapper"
		codeReq.UserWrapperVetoMask = WrapperVetoCodeFence
		codeReq.UserWrapperMiddleDigest = [12]byte{89, 0x33, 0x44}
		codeReq.Now = testTime.Add(26 * time.Second)
		dCode, hCode := e.BeginTurn(codeReq)
		require.False(t, dCode.Blocked, "current-request code-fence veto must prevent immediate Axis B rejection")
		e.FinishTurn(hCode, TurnOutcome{Now: codeReq.Now, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 2200, CachedTokens: 0, CompletionTokens: 400})

		// 4. Gate G must NOT mix light known-zero-cache outcomes with heavy CacheReadUnknown outcomes.
		var mixWrap [16]byte
		copy(mixWrap[:], []byte("gate-g-mix-wrap1"))
		for i := range 20 {
			in := requestFor("Go-http-client/1.1", "172.17.0.1", fmt.Sprintf("Light known zero #%02d", i))
			in.APIKeyID = 15
			in.Model = "gpt-6.2-sol"
			in.UserWrapperEligible = true
			in.UserWrapperHash = mixWrap
			in.UserWrapperMask = WrapperFamilyMCQ | WrapperFamilyAnswerSlot
			in.UserWrapperFamilyCount = 2
			in.UserWrapperMiddleDigest = [12]byte{byte(i + 1), 0x55, 0x66}
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			_, h := e.BeginTurn(in)
			e.FinishTurn(h, TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 2000, CachedTokens: 0, CompletionTokens: 120, ReasoningTokens: 0})
		}
		for i := range 10 {
			in := requestFor("Go-http-client/1.1", "172.17.0.1", fmt.Sprintf("Heavy unknown cache #%02d", i))
			in.APIKeyID = 15
			in.Model = "gpt-6.2-sol"
			in.UserWrapperEligible = true
			in.UserWrapperHash = mixWrap
			in.UserWrapperMask = WrapperFamilyMCQ | WrapperFamilyAnswerSlot
			in.UserWrapperFamilyCount = 2
			in.UserWrapperMiddleDigest = [12]byte{byte(i + 40), 0x55, 0x66}
			in.Now = testTime.Add(time.Duration(20+i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "unknown-cache heavy outcomes must never inflate Gate G for light known-zero cohort")
			e.FinishTurn(h, TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, CacheReadUnknown: true, StatusCode: 200, PromptTokens: 2000, CachedTokens: 0, CompletionTokens: 8000, ReasoningTokens: 4000})
		}
		probeMix := requestFor("Go-http-client/1.1", "172.17.0.1", "Probe Gate G mix")
		probeMix.APIKeyID = 15
		probeMix.Model = "gpt-6.2-sol"
		probeMix.UserWrapperEligible = true
		probeMix.UserWrapperHash = mixWrap
		probeMix.UserWrapperMask = WrapperFamilyMCQ | WrapperFamilyAnswerSlot
		probeMix.UserWrapperFamilyCount = 2
		probeMix.UserWrapperMiddleDigest = [12]byte{99, 0x55, 0x66}
		probeMix.Now = testTime.Add(31 * time.Second)
		dMix, _ := e.BeginTurn(probeMix)
		require.False(t, dMix.Blocked, "Gate G must evaluate output/reasoning strictly on the eligible known-cache cohort")

		// 5. Server-confirmed RequestClass="auto_review" is exempt from legacy template/uaProfile/VP rules,
		// whereas untrusted script scrapers spoofing model="codex-auto-review" are NOT granted blanket exemption.
		for i := range 25 {
			in := requestFor("Go-http-client/1.1", "172.17.0.1", fmt.Sprintf("Auto review PR diff #%02d", i))
			in.APIKeyID = 16
			in.Model = "codex-auto-review"
			in.RequestClass = "auto_review"
			in.SystemPromptHash = "review-sys-hash"
			in.SystemPromptBytes = 1500
			in.ReasoningEffort = "high"
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "server-confirmed auto_review turn #%d must never trigger template/uaProfile/VP block", i+1)
			e.FinishTurn(h, TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 2500, CachedTokens: 0, CompletionTokens: 3200, ReasoningTokens: 1600})
		}

		// 6. Same-key shard eviction regression (previously panicked with assignment to nil map when
		// shard-wide LRU evicted the same key's sole pipeline or cacheProof entry right before insert).
		cfgEv := blockConfig()
		cfgEv.VirtualPipelineMode = VirtualPipelineModeShadow
		eEv := NewEngine(cfgEv)
		// Key 16 and Key 32 map to the exact same keyAggShard (id & 15 == 0).
		// Insert 1 pipeline + 1 cacheProof on key 16 (oldest in shard LRU), then fill the shard cap on key 32,
		// then insert a 2nd pipeline + 2nd cacheProof on key 16 so shard eviction deletes key 16's sole entry!
		makePipeTurn := func(keyID int64, tag byte, ck string, at time.Time, cached int) {
			var sh [16]byte
			sh[0], sh[1] = byte(keyID), tag
			in := requestFor("Go-http-client/1.1", "172.17.0.1", fmt.Sprintf("shard eviction test key=%d tag=%d ck=%s", keyID, tag, ck))
			in.APIKeyID = keyID
			in.Model = "gpt-6.2-sol"
			in.SystemSkeletonHash = sh
			in.SystemStableBytes = 2200
			in.SystemStableTokens = 64
			if ck != "" {
				in.SessionID = ck
				in.HasSessionAnchor = true
				in.SessionFromCacheKeyOnly = true
			}
			in.Now = at
			_, h := eEv.BeginTurn(in)
			eEv.FinishTurn(h, TurnOutcome{Now: at, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 2000, CachedTokens: cached, CompletionTokens: 200})
		}
		makePipeTurn(16, 1, "", testTime, 0) // sole pipeline on key 16 (back of shard pipelineLRU)
		for i := range maxPipelinesPerKeyShard {
			// Spread across keys 32, 48, 64 (all shard 0) so per-key cap (24) isn't hit before shard cap (32).
			makePipeTurn(int64(32+16*(i/16)), byte(i+10), "", testTime.Add(time.Duration(i+1)*time.Second), 0)
		}
		// Now inserting a brand-new pipeline on key 16 evicts key 16's sole entry from shard pipelineLRU — must NOT panic!
		require.NotPanics(t, func() {
			makePipeTurn(16, 200, "", testTime.Add(100*time.Second), 0)
		})
		// Same test for shard cacheProofLRU: 1 proof on key 80 (shard 0), fill shard cap on keys 96/112, then add 2nd proof on key 80!
		makePipeTurn(80, 1, "ck-first-80", testTime.Add(110*time.Second), 500)
		for i := range maxCacheProofsPerKeyShard {
			makePipeTurn(int64(96+16*(i/64)), byte(i%200+1), fmt.Sprintf("ck-fill-%d", i), testTime.Add(time.Duration(111+i)*time.Second), 500)
		}
		require.NotPanics(t, func() {
			makePipeTurn(80, 2, "ck-second-80", testTime.Add(300*time.Second), 500)
		})

		// 7. shadowLimiter must reject stale pre-reset epoch writes.
		var lim shadowLimiter
		lim.reset(1)
		require.True(t, lim.allow(1, "k1", testTime.UnixNano()))
		lim.reset(2)
		require.False(t, lim.allow(1, "k2", testTime.UnixNano()), "stale pre-reset epoch must be rejected by shadowLimiter")
		require.True(t, lim.allow(2, "k2", testTime.UnixNano()))

		// 8. VirtualPipelineMode == "off" must NOT compute SaltResistantPromptSimHash fallback inside prepareRequest.
		cfgOff := blockConfig()
		cfgOff.VirtualPipelineMode = VirtualPipelineModeOff
		eOff := NewEngine(cfgOff)
		offReq := requestFor("Go-http-client/1.1", "172.17.0.1", strings.Repeat("Explain thermodynamics laws in detail with equations. ", 6))
		offReq.APIKeyID = 7
		_, hOff := eOff.BeginTurn(offReq)
		require.Zero(t, hOff.saltSimHash, "off mode must skip saltSimHash fallback inside prepareRequest")
		require.Zero(t, hOff.vpCount)
	})

	t.Run("Axis B zero-system-prompt 2-family wrapper enforces cleanly; Axis C single schema stays shadow-only; composite enforces", func(t *testing.T) {
		cfg := blockConfig()
		cfg.BlockAction = BlockActionSoftRefusal200
		cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
		e := NewEngine(cfg)

		var schemaHash [16]byte
		copy(schemaHash[:], []byte("custom-schema-01"))

		// 1) Custom JSON schema ALONE (no system skeleton, no wrapper) -> stays shadow-only even in enforce mode!
		for i := range 25 {
			in := requestFor("Go-http-client/1.1", "172.17.0.1", fmt.Sprintf("Extract invoice line items for order #%02d with tax breakdown.", i))
			in.APIKeyID = 1
			in.Model = "gpt-6.1-sol"
			in.ResponseFormatKind = ResponseFormatCustomSchema
			in.ResponseFormatHash = schemaHash
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked, "single schema alone must never self-enforce")
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 2500, CachedTokens: 0, CompletionTokens: 2300, ReasoningTokens: 850,
			})
		}

		// 2) Zero-system-prompt 2-family wrapper -> enforces cleanly with HTTP 200 soft refusal!
		var wrapHash [16]byte
		copy(wrapHash[:], []byte("mcq-cot-wrapper1"))
		for i := range 24 {
			in := requestFor("Go-http-client/1.1", "172.17.0.1", fmt.Sprintf("MCQ wrapper question #%02d", i))
			in.APIKeyID = 1
			in.Model = "gpt-6.2-sol"
			in.UserWrapperEligible = true
			in.UserWrapperHash = wrapHash
			in.UserWrapperMask = WrapperFamilyMCQ | WrapperFamilyAnswerSlot
			in.UserWrapperFamilyCount = 2
			in.UserWrapperMiddleDigest = [12]byte{byte(i + 1), 0xaa, 0xbb}
			in.Now = testTime.Add(time.Duration(i) * time.Second)
			d, h := e.BeginTurn(in)
			require.False(t, d.Blocked)
			e.FinishTurn(h, TurnOutcome{
				Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
				PromptTokens: 2200, CachedTokens: 0, CompletionTokens: 2200, ReasoningTokens: 900,
			})
		}
		probeWrap := requestFor("Go-http-client/1.1", "172.17.0.1", "MCQ wrapper question #25")
		probeWrap.APIKeyID = 1
		probeWrap.Model = "gpt-6.2-sol"
		probeWrap.UserWrapperEligible = true
		probeWrap.UserWrapperHash = wrapHash
		probeWrap.UserWrapperMask = WrapperFamilyMCQ | WrapperFamilyAnswerSlot
		probeWrap.UserWrapperFamilyCount = 2
		probeWrap.UserWrapperMiddleDigest = [12]byte{99, 0xaa, 0xbb}
		probeWrap.Now = testTime.Add(25 * time.Second)
		dw, _ := e.BeginTurn(probeWrap)
		require.True(t, dw.Blocked && dw.SoftRefusal)
		require.Equal(t, "pipeline", dw.QuarantineScope)
		require.Equal(t, "user_wrapper", dw.PipelineAxis)
	})

	t.Run("Axis D Cross-Key Global 4-Band LSH detects multi-key salt-padded Best-of-N without global blocking", func(t *testing.T) {
		cfg := blockConfig()
		cfg.DuplicateMinCount = 3 // Each key stays under local threshold (2 < 3), evading single-key Best-of-N!
		cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
		e := NewEngine(cfg)

		var schemaHash [16]byte
		copy(schemaHash[:], []byte("shared-axis-0001"))

		distinctPrompts := []string{
			strings.Repeat("Prove the existence and uniqueness of the fixed point under contraction mapping assumptions in complete metric spaces. ", 3),
			strings.Repeat("Analyze the thermodynamic entropy balance across an adiabatic Rankine turbine cycle with superheated steam stages. ", 3),
			strings.Repeat("Derive the chromatic polynomial for planar triangulation graphs using deletion contraction recurrence relations. ", 3),
			strings.Repeat("Evaluate distributed Raft consensus safety invariants during asymmetric network partitions and leader election timeouts. ", 3),
		}

		// Two unverified API keys (1 and 7) each deliver 2 salt-padded rollouts across 4 genuinely distinct prompts.
		for q, core := range distinctPrompts {
			for _, keyID := range []int64{1, 7} {
				for rep := range 2 {
					salted := fmt.Sprintf("%s 550e8400-e29b-41d4-a716-%04d%04d%04d", core, q, keyID, rep)
					sim, vb, vt := SaltResistantPromptSimHash(salted)
					in := requestFor("Go-http-client/1.1", "172.17.0.1", salted)
					in.APIKeyID = keyID
					in.Model = "gpt-6.2-sol"
					in.PromptHash = fmt.Sprintf("xkey-q%d-k%d-r%d", q, keyID, rep) // distinct exact hashes due to salt
					in.PromptBytes = len(salted)
					in.ResponseFormatKind = ResponseFormatCustomSchema
					in.ResponseFormatHash = schemaHash
					in.SaltResistantPromptSimHash = sim
					in.SaltResistantValidBytes = vb
					in.SaltResistantValidTokens = vt
					in.Now = testTime.Add(time.Duration(q*5+rep) * time.Second)
					d, h := e.BeginTurn(in)
					require.False(t, d.Blocked, "global LSH must never install a global cross-key block")
					e.FinishTurn(h, TurnOutcome{
						Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200,
						PromptTokens: 1500, CachedTokens: 0, CompletionTokens: 1200,
					})
				}
			}
		}
		snap := e.StatsSnapshot(testTime.Add(30 * time.Second))
		require.GreaterOrEqual(t, snap.VirtualPipelines.GlobalLSHOverlaps, int64(4))
		require.Equal(t, int64(1), snap.VirtualPipelines.GlobalLSHStrongBestOfN, "strongFired must edge-trigger once per pair window")
		require.Equal(t, int64(1), snap.SignalCounts["cross_key_best_of_n"])

		// Bilateral secondAxis check: mismatched secondAxis between keys must NOT fire strongBestOfN.
		eMismatch := NewEngine(cfg)
		var schemaA, schemaB [16]byte
		copy(schemaA[:], []byte("axis-mismatch-AA"))
		copy(schemaB[:], []byte("axis-mismatch-BB"))
		for q, core := range distinctPrompts {
			for _, keyID := range []int64{1, 7} {
				for rep := range 2 {
					salted := fmt.Sprintf("%s 550e8400-e29b-41d4-a716-%04d%04d%04d", core, q, keyID, rep)
					sim, vb, vt := SaltResistantPromptSimHash(salted)
					in := requestFor("Go-http-client/1.1", "172.17.0.1", salted)
					in.APIKeyID = keyID
					in.Model = "gpt-6.2-sol"
					in.PromptHash = fmt.Sprintf("mm-q%d-k%d-r%d", q, keyID, rep)
					in.PromptBytes = len(salted)
					in.ResponseFormatKind = ResponseFormatCustomSchema
					if keyID == 1 {
						in.ResponseFormatHash = schemaA
					} else {
						in.ResponseFormatHash = schemaB
					}
					in.SaltResistantPromptSimHash = sim
					in.SaltResistantValidBytes = vb
					in.SaltResistantValidTokens = vt
					in.Now = testTime.Add(time.Duration(q*5+rep) * time.Second)
					_, h := eMismatch.BeginTurn(in)
					eMismatch.FinishTurn(h, TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 1500, CachedTokens: 0, CompletionTokens: 1200})
				}
			}
		}
		snapMM := eMismatch.StatsSnapshot(testTime.Add(30 * time.Second))
		require.GreaterOrEqual(t, snapMM.VirtualPipelines.GlobalLSHOverlaps, int64(4))
		require.Zero(t, snapMM.VirtualPipelines.GlobalLSHStrongBestOfN, "mismatched secondAxis must never fire strongBestOfN")
	})
}

func TestMemoryFootprint4096ActorsAndSaturatedVirtualPipelines(t *testing.T) {
	if n := unsafe.Sizeof(actorRequestEvent{}); n > 32 {
		t.Fatalf("request slot is %d bytes", n)
	}
	if n := unsafe.Sizeof(actorOutcomeEvent{}); n > 24 {
		t.Fatalf("outcome slot is %d bytes", n)
	}
	if n := unsafe.Sizeof(pipelineOutcome{}); n > 32 {
		t.Fatalf("pipelineOutcome slot is %d bytes (must be <= 32)", n)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	c := blockConfig()
	c.Mode = ModeMonitor
	c.VirtualPipelineMode = VirtualPipelineModeShadow
	e := NewEngine(c)

	// 1. Saturate all 4096 actors across 64 shards.
	var counts [actorShardCount]int
	var prompts [maxEventsPerActor]string
	for i := range prompts {
		prompts[i] = fmt.Sprintf("%024x", i+1)
	}
	for candidate, filled := 0, 0; filled < c.MaxTrackedActors; candidate++ {
		ip := fmt.Sprintf("10.%d.%d.%d", candidate>>16, (candidate>>8)&255, candidate&255)
		in := requestFor("agent/1.0", ip, "engine-owned metadata")
		index := hashString(BuildActorKey(in.APIKeyID, "", ip, in.UserAgent)) & 63
		if counts[index] == shardCapacity(c.MaxTrackedActors, int(index)) {
			continue
		}
		counts[index]++
		filled++
		in.PromptBytes = 300
		for turn := 0; turn < max(maxEventsPerActor, maxOutcomesPerActor); turn++ {
			in.PromptHash = prompts[turn%len(prompts)]
			in.PromptSimHash = mix64(uint64(turn + 1))
			in.SessionID = strconv.Itoa(turn + 1)
			_, h := e.BeginTurn(in)
			e.FinishTurn(h, TurnOutcome{Now: testTime, Delivered: true, HasUsage: true, PromptTokens: 120000,
				CachedTokens: 108000, CompletionTokens: 2800, ReasoningTokens: 950})
		}
	}

	// 2. Saturate ALL 1,024 tracked keys + global shard-budgeted pipelines + cache proofs + 64-shard global LSH ring.
	for k := int64(1); k <= maxTrackedKeys; k++ {
		for pIdx := range 4 {
			var sh [16]byte
			sh[0], sh[1], sh[2], sh[3] = byte(k), byte(k>>8), byte(pIdx), 0x77
			for o := range maxPipelineOutcomes {
				in := requestFor("Go-http-client/1.1", "172.17.0.1", "saturated virtual pipeline payload")
				in.APIKeyID = k
				in.Model = fmt.Sprintf("model-%d", (int(k)+pIdx)%64)
				in.SessionID = fmt.Sprintf("ck-%d-%d", k, pIdx)
				in.HasSessionAnchor = true
				in.SessionFromCacheKeyOnly = true
				in.SystemSkeletonHash = sh
				in.SystemStableBytes = 2200
				in.SystemStableTokens = 64
				in.SaltResistantPromptSimHash = mix64(uint64(k*10000 + int64(pIdx*100+o)))
				in.SaltResistantValidBytes = 300
				in.SaltResistantValidTokens = 40
				in.PromptHash = fmt.Sprintf("%024x", int(k)*100000+pIdx*100+o)
				in.Now = testTime.Add(time.Duration(o) * time.Second)
				_, h := e.BeginTurn(in)
				cached := 0
				if o == 0 {
					cached = 100 // also saturate shard cacheProofLRU across all 1024 keys
				}
				e.FinishTurn(h, TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, PromptTokens: 2000, CachedTokens: cached, CompletionTokens: 2100, ReasoningTokens: 900})
			}
		}
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	retained := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	runtime.KeepAlive(e)
	t.Logf("4096 full actors + ALL 1024 keys saturated virtual pipelines + cache proofs + 64-shard global LSH: %d bytes (%.3f MiB) retained", retained, float64(retained)/(1<<20))
	if retained <= 0 || retained >= 64<<20 {
		t.Fatalf("expected retained heap under 64 MiB with ALL 1024 keys saturated, measured %d bytes", retained)
	}
}
