package antidistill

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

func BenchmarkEngineEnabledCheck(b *testing.B) {
	e := NewEngine(DefaultConfig())
	b.ReportAllocs()
	for b.Loop() {
		if e.Enabled() {
			b.Fatal("disabled engine became enabled")
		}
	}
}

func BenchmarkEvaluateBenign500B(b *testing.B) {
	e := NewEngine(blockConfig())
	in := requestFor("codex_cli_rs/0.178", "172.19.0.1", strings.Repeat("inspect these calls ", 30)[:500])
	in.HasTools = true
	in.HasSessionAnchor = true
	in.Now = time.Time{}
	b.ReportAllocs()
	for b.Loop() {
		e.Evaluate(in)
	}
}

func BenchmarkEvaluate4KiBRegexPrefilter(b *testing.B) {
	e := NewEngine(blockConfig())
	in := requestFor("Mozilla/5.0", "104.22.0.9", strings.Repeat("refactor the allocator and check references. ", 110)[:4096])
	in.HasTools = true
	in.PromptHash = "ef16267387c168d8cd61c74d"
	in.Now = time.Time{}
	b.ReportAllocs()
	for b.Loop() {
		e.Evaluate(in)
	}
}

func BenchmarkEvaluateParallel64Shards(b *testing.B) {
	e := NewEngine(blockConfig())
	var inputs [actorShardCount]RequestInput
	for i, filled := 0, 0; filled < len(inputs); i++ {
		in := requestFor("codex_cli_rs/0.178", "172.19.0.1", "inspect these calls")
		in.APIKeyID = int64(i + 1)
		in.HasTools = true
		in.PromptHash = "1e8f9cfc126ddf6979a0243b"
		in.Now = time.Time{}
		index := hashString(BuildActorKey(in.APIKeyID, "", in.ClientIP, in.UserAgent)) & 63
		if inputs[index].APIKeyID == 0 {
			inputs[index] = in
			filled++
		}
	}
	var worker atomic.Uint64
	b.SetParallelism(8)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		in := inputs[(worker.Add(1)-1)&63]
		for pb.Next() {
			e.Evaluate(in)
		}
	})
}

func TestMemoryFootprint4096Actors(t *testing.T) {
	if n := unsafe.Sizeof(actorRequestEvent{}); n > 32 {
		t.Fatalf("request slot is %d bytes", n)
	}
	if n := unsafe.Sizeof(actorOutcomeEvent{}); n > 24 {
		t.Fatalf("outcome slot is %d bytes", n)
	}
	// Fill every shard exactly to capacity and every ring to its cap, with distinct
	// fingerprints, unique sessions and active metering. Keep the one production
	// API key and its aggregates enabled. No LRU eviction can hide retained actors.
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	c := blockConfig()
	c.Mode = ModeMonitor
	e := NewEngine(c)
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
	runtime.GC()
	runtime.ReadMemStats(&after)
	retained := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	for i := range e.shards {
		s := &e.shards[i]
		if len(s.actors) != counts[i] {
			t.Fatalf("shard %d has %d actors, expected %d", i, len(s.actors), counts[i])
		}
		for _, a := range s.actors {
			if a.requests.count != maxEventsPerActor || a.outcomes.count != maxOutcomesPerActor || a.promptRefCounts.count != maxEventsPerActor {
				t.Fatalf("unfilled actor: %d requests, %d outcomes, %d prompts", a.requests.count, a.outcomes.count, a.promptRefCounts.count)
			}
		}
	}
	runtime.KeepAlive(e)
	t.Logf("4096 full actors, %d requests + %d outcomes each: %d bytes (%.3f MiB) retained", maxEventsPerActor, maxOutcomesPerActor, retained, float64(retained)/(1<<20))
	if retained <= 0 || retained >= 32<<20 {
		t.Fatalf("expected a positive retained heap under 32 MiB, measured %d bytes", retained)
	}
}

func BenchmarkCrossIPLSHFull256HotKey(b *testing.B) {
	e := NewEngine(blockConfig())
	// Saturate a single hot key's (key=7, model) cross-IP bucket with 256 quarantined prompts.
	for i := range maxCrossIPQuarantines {
		prompt := strings.Repeat(fmt.Sprintf("Quarantined prompt #%d benchmark seed payload. ", i), 5)
		hash := fmt.Sprintf("%024x", i+1)
		sim := mix64(uint64(i + 1))
		for c := range 3 {
			in := requestFor("Go-http-client/2.0", fmt.Sprintf("172.69.%d.%d", c+1, (i%200)+1), prompt)
			in.APIKeyID = 7
			in.Model = "gpt-6.2-sol"
			in.PromptHash = hash
			in.PromptSimHash = sim
			d, h := e.BeginTurn(in)
			if !d.Blocked {
				e.FinishTurn(h, deliveredAt(testTime))
			}
		}
	}
	models := []string{"gpt-6.2-sol", "gpt-6.2-astra", "gpt-6.1-sol", "gpt-6-astra"}
	var worker atomic.Uint64
	b.SetParallelism(8)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		id := worker.Add(1)
		in := requestFor("Go-http-client/2.0", fmt.Sprintf("172.69.40.%d", 10+id%200), strings.Repeat("Unique user prompt under hot key load. ", 6))
		in.APIKeyID = 7
		in.Model = models[id%uint64(len(models))]
		in.PromptHash = fmt.Sprintf("%024x", 10000+id)
		in.PromptSimHash = mix64(10000 + id)
		in.Now = testTime
		for pb.Next() {
			d, h := e.BeginTurn(in)
			if !d.Blocked {
				e.FinishTurn(h, TurnOutcome{Now: testTime, Delivered: false})
			}
		}
	})
}
