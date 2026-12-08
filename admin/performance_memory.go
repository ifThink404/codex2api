package admin

import (
	"math"
	"runtime/metrics"
)

// Fixed metrics only: no heap walk, runtime.ReadMemStats, forced GC or labels.
// Each reader owns its histogram backing storage; captures never share the
// background sampler's metrics.Sample values.
var performanceMemoryNames = []string{
	"/gc/heap/allocs:objects", "/gc/heap/frees:objects", "/gc/heap/frees:bytes", "/gc/heap/objects:objects",
	"/memory/classes/heap/unused:bytes", "/memory/classes/metadata/other:bytes", "/memory/classes/profiling/buckets:bytes",
	"/memory/classes/other:bytes", "/memory/classes/os-stacks:bytes", "/gc/gomemlimit:bytes", "/gc/gogc:percent",
	"/gc/scan/heap:bytes", "/gc/scan/stack:bytes", "/gc/limiter/last-enabled:gc-cycle",
	"/cpu/classes/gc/mark/assist:cpu-seconds", "/cpu/classes/scavenge/total:cpu-seconds", "/sched/latencies:seconds",
	"/memory/classes/heap/objects:bytes", "/gc/heap/live:bytes", "/memory/classes/total:bytes", "/memory/classes/heap/released:bytes",
	"/gc/heap/allocs:bytes", "/gc/cycles/total:gc-cycles", "/memory/classes/heap/free:bytes", "/memory/classes/heap/stacks:bytes",
}

type performanceMemory struct {
	Available                bool    `json:"available"`
	AllocObjects             uint64  `json:"alloc_objects"`
	FreedObjects             uint64  `json:"freed_objects"`
	FreedBytes               uint64  `json:"freed_bytes"`
	HeapObjects              uint64  `json:"heap_objects"` // Live or not yet swept; not all are retained.
	HeapUnusedBytes          uint64  `json:"heap_unused_bytes"`
	MetadataOtherBytes       uint64  `json:"metadata_other_bytes"`
	ProfilingBytes           uint64  `json:"profiling_bytes"`
	OtherBytes               uint64  `json:"other_bytes"`
	OSStackBytes             uint64  `json:"os_stack_bytes"`
	GoMemoryLimitBytes       uint64  `json:"go_memory_limit_bytes"`
	GCPercent                uint64  `json:"gc_percent"`
	ScanHeapBytes            uint64  `json:"scan_heap_bytes"`
	ScanStackBytes           uint64  `json:"scan_stack_bytes"`
	GCLimiterLastCycle       uint64  `json:"gc_limiter_last_cycle"`
	GCAssistCPUSeconds       float64 `json:"gc_assist_cpu_seconds"`
	ScavengeCPUSeconds       float64 `json:"scavenge_cpu_seconds"`
	SchedulerP99MS           float64 `json:"scheduler_p99_ms"`
	SchedulerSamples         uint64  `json:"scheduler_samples"`
	HeapBytes                uint64  `json:"heap_bytes"`
	LiveBytes                uint64  `json:"live_bytes"`
	GoManagedBytes           uint64  `json:"go_managed_bytes"` // total minus released, not RSS.
	ReleasedBytes            uint64  `json:"released_bytes"`
	AllocBytes               uint64  `json:"alloc_bytes"`
	GCCycles                 uint64  `json:"gc_cycles"`
	HeapFreeBytes            uint64  `json:"heap_free_bytes"`
	StackBytes               uint64  `json:"stack_bytes"`
	RatesAvailable           bool    `json:"rates_available"`
	FreedBytesPerSecond      float64 `json:"freed_bytes_per_second"`
	AllocObjectsPerSecond    float64 `json:"alloc_objects_per_second"`
	HeapGrowthBytesPerSecond float64 `json:"heap_growth_bytes_per_second"`
	GCAssistCores            float64 `json:"gc_assist_cores"`
	ScavengeCores            float64 `json:"scavenge_cores"`
}

type performanceMemoryReader struct {
	samples       []metrics.Sample
	lastScheduler []uint64
}

func (r *performanceMemoryReader) read() performanceMemory {
	if r.samples == nil {
		r.samples = make([]metrics.Sample, len(performanceMemoryNames))
		for i, name := range performanceMemoryNames {
			r.samples[i].Name = name
		}
	}
	metrics.Read(r.samples)
	u := func(i int) uint64 {
		if v := r.samples[i].Value; v.Kind() == metrics.KindUint64 {
			return v.Uint64()
		}
		return 0
	}
	f := func(i int) float64 {
		if v := r.samples[i].Value; v.Kind() == metrics.KindFloat64 {
			return v.Float64()
		}
		return 0
	}
	p := performanceMemory{Available: true, AllocObjects: u(0), FreedObjects: u(1), FreedBytes: u(2), HeapObjects: u(3), HeapUnusedBytes: u(4), MetadataOtherBytes: u(5), ProfilingBytes: u(6), OtherBytes: u(7), OSStackBytes: u(8), GoMemoryLimitBytes: u(9), GCPercent: u(10), ScanHeapBytes: u(11), ScanStackBytes: u(12), GCLimiterLastCycle: u(13), GCAssistCPUSeconds: f(14), ScavengeCPUSeconds: f(15), HeapBytes: u(17), LiveBytes: u(18), GoManagedBytes: deltaUint(u(19), u(20)), ReleasedBytes: u(20), AllocBytes: u(21), GCCycles: u(22), HeapFreeBytes: u(23), StackBytes: u(24)}
	for _, s := range r.samples {
		if s.Value.Kind() == metrics.KindBad {
			p.Available = false
		}
	}
	if v := r.samples[16].Value; v.Kind() == metrics.KindFloat64Histogram {
		h := v.Float64Histogram()
		p.SchedulerP99MS = histogramIntervalP99(h.Buckets, h.Counts, r.lastScheduler) * 1000
		if len(r.lastScheduler) == len(h.Counts) {
			for i, n := range h.Counts {
				p.SchedulerSamples += deltaUint(n, r.lastScheduler[i])
			}
		}
		r.lastScheduler = append(r.lastScheduler[:0], h.Counts...)
	}
	return p
}

func deriveMemoryRates(p *performanceMemory, before performanceMemory, seconds float64) {
	if seconds <= 0 || !p.Available || !before.Available {
		return
	}
	p.RatesAvailable = true
	p.FreedBytesPerSecond = float64(deltaUint(p.FreedBytes, before.FreedBytes)) / seconds
	p.AllocObjectsPerSecond = float64(deltaUint(p.AllocObjects, before.AllocObjects)) / seconds
	p.HeapGrowthBytesPerSecond = (float64(p.HeapBytes) - float64(before.HeapBytes)) / seconds
	p.GCAssistCores = math.Max(0, p.GCAssistCPUSeconds-before.GCAssistCPUSeconds) / seconds
	p.ScavengeCores = math.Max(0, p.ScavengeCPUSeconds-before.ScavengeCPUSeconds) / seconds
}
