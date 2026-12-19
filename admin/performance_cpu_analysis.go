package admin

import "github.com/codex2api/internal/perfmon"

type cpuEvidence struct {
	Code   string  `json:"code"`
	Reason string  `json:"reason"`
	Value  float64 `json:"value"`
}

func cpuEvidenceFor(p performancePoint) []cpuEvidence {
	var out []cpuEvidence
	add := func(code, reason string, value float64) { out = append(out, cpuEvidence{code, reason, value}) }
	if !p.CPU.RatesAvailable {
		add("cpu_baseline_unavailable", "CPU rates need two valid samples from the same process. Zero on a first/missing sample is not idle CPU.", 0)
		return out
	}
	add("function_profile", "Use cpu.pprof flat and cumulative stacks to locate actual on-CPU work; gauges and goroutine waits alone cannot identify a hot function.", p.CPUCores)
	if total := p.CPU.UserCores + p.CPU.SystemCores; total > .1 && p.CPU.SystemCores/total >= .25 {
		add("system_cpu_share", "At least 25% of measured process CPU is kernel time; inspect I/O, networking, page faults and system call stacks. It is not proven application computation.", p.CPU.SystemCores/total)
	}
	var gc, busy float64
	for _, c := range p.CPU.Classes {
		if !c.RatesAvailable || c.Name == "idle" || c.Name == "gc/mark/idle" {
			continue
		}
		busy += c.Cores
		if c.Name == "gc/mark/assist" || c.Name == "gc/mark/dedicated" || c.Name == "gc/pause" {
			gc += c.Cores
		}
	}
	if busy > .1 && gc/busy >= .2 {
		add("runtime_gc_share", "Compulsory GC is at least 20% of Go's estimated busy CPU classes; compare allocation profiles. These estimates are not an OS CPU decomposition.", gc/busy)
	}
	if p.CPU.ThrottleRatesOK && p.CPU.ThrottledPerSec > 0 {
		add("cpu_throttled", "The cgroup accumulated CPU throttling time; check quota and cpuset. Cgroup counters include its other processes and throttled seconds may exceed wall seconds.", p.CPU.ThrottledPerSec)
	}
	if p.CPU.PressureRatesOK && p.CPU.PressurePercent >= 5 {
		add("cpu_pressure", "Runnable tasks spent at least 5% of the interval waiting for CPU; check pressure_scope to distinguish host from cgroup pressure.", p.CPU.PressurePercent)
	}
	if p.Memory.SchedulerSamples > 0 && p.Memory.SchedulerP99MS >= 20 {
		add("scheduler_wait", "Scheduled goroutines show an interval P99 wait of at least 20 ms; inspect saturation, throttling and competing work, not only connection counts.", p.Memory.SchedulerP99MS)
	}
	if p.MutexWaitPerSecond >= 1 {
		add("mutex_wait", "Aggregate runtime mutex waiting exceeds one goroutine-second per second; it is waiting, not CPU consumption. Compare goroutine/mutex profiles if available.", p.MutexWaitPerSecond)
	}
	return out
}

type cpuComparison struct {
	Seconds           float64                      `json:"seconds"`
	ProcessAvailable  bool                         `json:"process_available"`
	ProcessCPUSeconds float64                      `json:"process_cpu_seconds"`
	AverageCores      float64                      `json:"average_cores"`
	Detail            performanceCPU               `json:"detail"`
	BodyStarts        uint64                       `json:"http_body_starts"`
	BodyCompletions   uint64                       `json:"http_body_completions"`
	BodyInputBytes    uint64                       `json:"http_body_input_bytes"`
	ResponseWork      [2]perfmon.ResponseWorkStats `json:"response_work_delta"`
	Stages            []perfmon.StageStats         `json:"stage_deltas"`
}

// Window-aligned counters include all work on the process, not just requests
// that begin and end within the window. Do not divide this into per-user CPU.
func compareCPU(a, b performanceMemoryBoundary) cpuComparison {
	out := cpuComparison{Seconds: b.At.Sub(a.At).Seconds(), Detail: b.CPU}
	// Instant memory captures have no useful CPU interval. Dividing an OS
	// accounting tick by a few microseconds would manufacture a CPU spike.
	if out.Seconds < 1 {
		return out
	}
	deriveCPURates(&out.Detail, a.CPU, out.Seconds)
	out.ProcessAvailable = out.Detail.RatesAvailable
	if out.ProcessAvailable {
		out.AverageCores = out.Detail.UserCores + out.Detail.SystemCores
		out.ProcessCPUSeconds = out.AverageCores * out.Seconds
	}
	for i, after := range b.Bodies {
		before := a.Bodies[i]
		if after.Route != before.Route {
			continue
		}
		out.BodyStarts += deltaUint(after.Started, before.Started)
		out.BodyCompletions += deltaUint(after.Completed, before.Completed)
		out.BodyInputBytes += deltaUint(after.InputBytes, before.InputBytes)
	}
	for i, after := range b.ResponseWork {
		before := a.ResponseWork[i]
		out.ResponseWork[i].Name = after.Name
		if after.Name != before.Name || !after.Enabled || !before.Enabled || after.CaptureID != before.CaptureID {
			continue
		}
		out.ResponseWork[i] = perfmon.ResponseWorkStats{Name: after.Name, Enabled: true, CaptureID: after.CaptureID, Calls: deltaUint(after.Calls, before.Calls), InputBytes: deltaUint(after.InputBytes, before.InputBytes)}
		for k := range after.SizeBuckets {
			out.ResponseWork[i].SizeBuckets[k] = deltaUint(after.SizeBuckets[k], before.SizeBuckets[k])
		}
	}
	for _, after := range b.Stages {
		for _, before := range a.Stages {
			if after.Name != before.Name {
				continue
			}
			out.Stages = append(out.Stages, perfmon.StageStats{Name: after.Name, Calls: deltaUint(after.Calls, before.Calls), WallNanos: deltaUint(after.WallNanos, before.WallNanos), InputBytes: deltaUint(after.InputBytes, before.InputBytes), Active: after.Active, ActiveInputBytes: after.ActiveInputBytes})
			break
		}
	}
	return out
}
