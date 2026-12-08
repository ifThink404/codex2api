package admin

import (
	"time"

	"github.com/codex2api/internal/perfmon"
)

type performanceMemoryBoundary struct {
	RetryReplay  perfmon.RetryReplayStats     `json:"retry_replay"`
	CPU          performanceCPU               `json:"cpu_detail"`
	ResponseWork [2]perfmon.ResponseWorkStats `json:"response_work"`
	Stages       []perfmon.StageStats         `json:"stages"`
	At           time.Time                    `json:"at"`
	Memory       performanceMemory            `json:"memory"`
	System       performanceSystemMemory      `json:"system_memory"`
	Bodies       [5]perfmon.BodyStats         `json:"request_bodies"`
}

func memoryBoundary(r *performanceMemoryReader, cpu *performanceCPUReader) performanceMemoryBoundary {
	stages := perfmon.Snapshot()
	return performanceMemoryBoundary{At: time.Now().UTC(), CPU: cpu.read(), ResponseWork: perfmon.ResponseWorkSnapshot(), Stages: stages[:], Memory: r.read(), System: readPerformanceSystemMemory(), Bodies: perfmon.BodySnapshot(), RetryReplay: perfmon.RetryReplaySnapshot()}
}

type memoryEvidence struct {
	Code   string  `json:"code"`
	Reason string  `json:"reason"`
	Value  float64 `json:"value"`
}

// Evidence suggests the next measurement; it must not claim a leak or add
// overlapping payload gauges together as though they were process RSS.
func memoryEvidenceFor(p performancePoint) []memoryEvidence {
	out := make([]memoryEvidence, 0, 8)
	add := func(code, reason string, n float64) { out = append(out, memoryEvidence{code, reason, n}) }
	if !p.Memory.Available {
		add("missing_memory_sample", "Runtime memory counters are unavailable; collect from the updated instance.", 0)
		return out
	}
	if current, ok := p.SystemMemory.Cgroup["current"]; ok {
		if limit := p.SystemMemory.Cgroup["memory.max"]; limit > 0 && float64(current)/float64(limit) >= .85 {
			add("container_near_limit", "Cgroup memory is at least 85% of its limit; inspect anon/file/sock/slab and memory.events. This includes other processes and page cache.", float64(current)/float64(limit))
		}
	}
	if pressure := p.SystemMemory.Pressure["full_avg10"]; pressure > 0 {
		add("memory_pressure", "Memory PSI full stalls occurred in the last 10 seconds; scope is recorded in system_memory.scope.", pressure)
	}
	if p.AllocBytesPerSecond > float64(p.Memory.LiveBytes) && p.AllocBytesPerSecond > 64<<20 {
		add("allocation_churn", "More than one live heap is allocated per second; compare alloc_space between the paired heap profiles.", p.AllocBytesPerSecond)
	}
	if p.Memory.GoManagedBytes > 0 && float64(p.Memory.HeapFreeBytes+p.Memory.HeapUnusedBytes)/float64(p.Memory.GoManagedBytes) > .2 {
		add("heap_slack", "Free or unused heap spans exceed 20% of managed memory; distinguish releasable pages from in-span slack, not all of which can be returned immediately.", float64(p.Memory.HeapFreeBytes+p.Memory.HeapUnusedBytes))
	}
	var capacity int64
	for _, b := range p.Bodies {
		capacity += b.CapacityBytes
	}
	if capacity > 0 {
		add("inflight_bodies", "Live HTTP body backing buffers; overlapping copies/cache payloads must not be added as RSS. Compare active count and duration buckets as load drains.", float64(capacity))
	}
	if p.Cache.Available && p.Cache.SharedPayloadBytes > 0 {
		add("cache_retention", "Response cache unique JSON bytes exclude object/index overhead and may overlap active readers; compare heap inuse_space after traffic drains.", float64(p.Cache.SharedPayloadBytes))
	}
	if p.RetryReplay.MemoryBytes > 0 {
		add("retry_replay", "Live continuous-retry response buffer capacity. Spilled buffers release heap storage; this excludes disk page cache and request bodies.", float64(p.RetryReplay.MemoryBytes))
	}
	if p.Memory.GoMemoryLimitBytes < 1<<62 && float64(p.Memory.GoManagedBytes) > float64(p.Memory.GoMemoryLimitBytes)*.9 {
		add("go_soft_limit", "Go managed memory is near its soft limit; inspect GC assist and last limiter cycle alongside container headroom.", float64(p.Memory.GoMemoryLimitBytes))
	}
	return out
}

type memoryComparison struct {
	Seconds         float64 `json:"seconds"`
	AllocatedBytes  uint64  `json:"allocated_bytes"`
	FreedBytes      uint64  `json:"freed_bytes"`
	HeapChangeBytes int64   `json:"heap_change_bytes"`
	LiveChangeBytes int64   `json:"live_change_bytes"`
	GCCycles        uint64  `json:"gc_cycles"`
	LiveComparable  bool    `json:"live_comparable"`
}

func compareMemory(before, after performanceMemoryBoundary) memoryComparison {
	gc := deltaUint(after.Memory.GCCycles, before.Memory.GCCycles)
	return memoryComparison{Seconds: after.At.Sub(before.At).Seconds(), AllocatedBytes: deltaUint(after.Memory.AllocBytes, before.Memory.AllocBytes), FreedBytes: deltaUint(after.Memory.FreedBytes, before.Memory.FreedBytes), HeapChangeBytes: int64(after.Memory.HeapBytes) - int64(before.Memory.HeapBytes), LiveChangeBytes: int64(after.Memory.LiveBytes) - int64(before.Memory.LiveBytes), GCCycles: gc, LiveComparable: gc > 0 && before.Memory.Available && after.Memory.Available}
}
