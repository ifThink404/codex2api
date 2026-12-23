package admin

import (
	"math"
	"runtime/metrics"
)

type performanceProcessTimes struct {
	Available          bool    `json:"available"`
	UserSeconds        float64 `json:"user_seconds"`
	SystemSeconds      float64 `json:"system_seconds"`
	ResourcesAvailable bool    `json:"resources_available"`
	VoluntarySwitches  uint64  `json:"voluntary_switches"`
	ForcedSwitches     uint64  `json:"forced_switches"`
	MinorFaults        uint64  `json:"minor_faults"`
	MajorFaults        uint64  `json:"major_faults"`
}

func performanceProcessCPU() (float64, bool) {
	p := readPerformanceProcessTimes()
	return p.UserSeconds + p.SystemSeconds, p.Available
}

var performanceCPUClassNames = [...]string{"user", "gc/mark/assist", "gc/mark/dedicated", "gc/mark/idle", "gc/pause", "scavenge/assist", "scavenge/background", "idle"}

type performanceCPUClass struct {
	Name           string  `json:"name"`
	Available      bool    `json:"available"`
	Seconds        float64 `json:"seconds"`
	Cores          float64 `json:"estimated_cores"`
	RatesAvailable bool    `json:"rates_available"`
}

type performanceCPU struct {
	Process           performanceProcessTimes                            `json:"process"`
	System            performanceSystemCPU                               `json:"system"`
	Classes           [len(performanceCPUClassNames)]performanceCPUClass `json:"go_classes"`
	RatesAvailable    bool                                               `json:"rates_available"`
	UserCores         float64                                            `json:"user_cores"`
	SystemCores       float64                                            `json:"system_cores"`
	VoluntaryPerSec   float64                                            `json:"voluntary_switches_per_second"`
	ForcedPerSec      float64                                            `json:"forced_switches_per_second"`
	MinorFaultsPerSec float64                                            `json:"minor_faults_per_second"`
	MajorFaultsPerSec float64                                            `json:"major_faults_per_second"`
	ThrottleRatesOK   bool                                               `json:"throttle_rates_available"`
	ThrottledPerSec   float64                                            `json:"throttled_seconds_per_second"`
	PressureRatesOK   bool                                               `json:"pressure_rates_available"`
	PressurePercent   float64                                            `json:"pressure_some_percent"`
}

type performanceCPUReader struct {
	samples [len(performanceCPUClassNames)]metrics.Sample
	ready   bool
}

func (r *performanceCPUReader) read() performanceCPU {
	if !r.ready {
		for i, name := range performanceCPUClassNames {
			r.samples[i].Name = "/cpu/classes/" + name + ":cpu-seconds"
		}
		r.ready = true
	}
	metrics.Read(r.samples[:])
	out := performanceCPU{Process: readPerformanceProcessTimes(), System: readPerformanceSystemCPU()}
	for i, sample := range r.samples {
		out.Classes[i].Name = performanceCPUClassNames[i]
		if sample.Value.Kind() == metrics.KindFloat64 {
			out.Classes[i].Available = true
			out.Classes[i].Seconds = sample.Value.Float64()
		}
	}
	return out
}

func deriveCPURates(p *performanceCPU, before performanceCPU, seconds float64) {
	if seconds <= 0 {
		return
	}
	if p.Process.Available && before.Process.Available && p.Process.UserSeconds >= before.Process.UserSeconds && p.Process.SystemSeconds >= before.Process.SystemSeconds {
		p.RatesAvailable = true
		p.UserCores = (p.Process.UserSeconds - before.Process.UserSeconds) / seconds
		p.SystemCores = (p.Process.SystemSeconds - before.Process.SystemSeconds) / seconds
		if p.Process.ResourcesAvailable && before.Process.ResourcesAvailable {
			p.VoluntaryPerSec = float64(deltaUint(p.Process.VoluntarySwitches, before.Process.VoluntarySwitches)) / seconds
			p.ForcedPerSec = float64(deltaUint(p.Process.ForcedSwitches, before.Process.ForcedSwitches)) / seconds
			p.MinorFaultsPerSec = float64(deltaUint(p.Process.MinorFaults, before.Process.MinorFaults)) / seconds
			p.MajorFaultsPerSec = float64(deltaUint(p.Process.MajorFaults, before.Process.MajorFaults)) / seconds
		}
	}
	for i := range p.Classes {
		a, b := &p.Classes[i], before.Classes[i]
		if a.Available && b.Available && a.Name == b.Name && a.Seconds >= b.Seconds {
			a.RatesAvailable = true
			a.Cores = math.Max(0, a.Seconds-b.Seconds) / seconds
		}
	}
	if p.System.Scope == before.System.Scope && p.System.identity == before.System.identity {
		if a, b := p.System.ThrottledSeconds, before.System.ThrottledSeconds; a != nil && b != nil && *a >= *b {
			p.ThrottleRatesOK = true
			p.ThrottledPerSec = (*a - *b) / seconds
		}
		a, ok := p.System.Pressure["some_total"]
		b, wasOK := before.System.Pressure["some_total"]
		if ok && wasOK && a >= b {
			p.PressureRatesOK = true
			p.PressurePercent = math.Min(100, (a-b)/1e6/seconds*100)
		}
	}
}
