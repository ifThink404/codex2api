package admin

import (
	"crypto/sha256"
	"math"
	"path"
	"runtime"
	"strconv"
	"strings"
)

type performanceSystemCPU struct {
	Scope            string             `json:"scope"`
	PressureScope    string             `json:"pressure_scope,omitempty"`
	QuotaCores       *float64           `json:"quota_cores,omitempty"`
	CPUSetCores      int                `json:"cpuset_cores,omitempty"`
	Stats            map[string]uint64  `json:"stats,omitempty"`
	ThrottledSeconds *float64           `json:"throttled_seconds,omitempty"`
	Pressure         map[string]float64 `json:"pressure,omitempty"`
	Unavailable      []string           `json:"unavailable,omitempty"`
	identity         [32]byte           // Detect cgroup moves without exporting paths/IDs.
}

func readPerformanceSystemCPU() performanceSystemCPU {
	if runtime.GOOS != "linux" {
		return performanceSystemCPU{Scope: "unsupported", Unavailable: []string{"linux_cpu_counters"}}
	}
	return readLinuxPerformanceCPU(readPerformanceCounterFile)
}

// Reuse the fixed 32 KiB counter-file limit. No process/thread enumeration,
// per-thread scheduling traces or per-request procfs access.
func readLinuxPerformanceCPU(read func(string) ([]byte, error)) performanceSystemCPU {
	out := performanceSystemCPU{Scope: "host"}
	base := "/sys/fs/cgroup"
	membership := ""
	if raw, err := read("/proc/self/cgroup"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "0::/") {
				membership = line
				candidate := path.Join(base, path.Clean("/"+strings.TrimPrefix(line, "0::/")))
				if _, err := read(candidate + "/cpu.stat"); err == nil {
					base = candidate
				}
				break
			}
		}
	}
	if raw, err := read(base + "/cpu.stat"); err == nil {
		out.Scope = "cgroup_v2"
		out.Stats = selectedCounters(raw, "usage_usec", "user_usec", "system_usec", "nr_periods", "nr_throttled", "throttled_usec", "nr_bursts", "burst_usec")
		if n, ok := out.Stats["throttled_usec"]; ok {
			x := float64(n) / 1e6
			out.ThrottledSeconds = &x
		}
		if raw, err := read(base + "/cpu.max"); err == nil {
			out.QuotaCores = parseCPUQuota(strings.Fields(string(raw)))
		} else {
			out.Unavailable = append(out.Unavailable, "cpu.max")
		}
		if raw, err := read(base + "/cpuset.cpus.effective"); err == nil {
			out.CPUSetCores = countCPUSet(strings.TrimSpace(string(raw)))
		} else {
			out.Unavailable = append(out.Unavailable, "cpuset.cpus.effective")
		}
		if raw, err := read(base + "/cpu.pressure"); err == nil {
			out.Pressure = parseMemoryPressure(raw)
			out.PressureScope = "cgroup_v2"
		}
	} else {
		for _, candidate := range []string{"/sys/fs/cgroup/cpu", "/sys/fs/cgroup/cpu,cpuacct"} {
			if raw, err := read(candidate + "/cpu.stat"); err == nil {
				base, out.Scope = candidate, "cgroup_v1"
				out.Stats = selectedCounters(raw, "nr_periods", "nr_throttled", "throttled_time")
				if n, ok := out.Stats["throttled_time"]; ok {
					x := float64(n) / 1e9
					out.ThrottledSeconds = &x
				}
				q, e1 := read(base + "/cpu.cfs_quota_us")
				p, e2 := read(base + "/cpu.cfs_period_us")
				if e1 == nil && e2 == nil {
					out.QuotaCores = parseCPUQuota([]string{strings.TrimSpace(string(q)), strings.TrimSpace(string(p))})
				} else {
					out.Unavailable = append(out.Unavailable, "cpu.cfs_quota_us")
				}
				break
			}
		}
		if out.Scope == "host" {
			out.Unavailable = append(out.Unavailable, "cgroup_cpu")
		}
	}
	if out.Pressure == nil {
		if raw, err := read("/proc/pressure/cpu"); err == nil {
			out.Pressure = parseMemoryPressure(raw)
			out.PressureScope = "host"
		} else {
			out.Unavailable = append(out.Unavailable, "cpu.pressure")
		}
	}
	out.identity = sha256.Sum256([]byte(base + "\n" + membership + "\n" + out.PressureScope))
	return out
}

func parseCPUQuota(fields []string) *float64 {
	if len(fields) != 2 {
		return nil
	}
	quota, e1 := strconv.ParseFloat(fields[0], 64)
	period, e2 := strconv.ParseFloat(fields[1], 64)
	if e1 != nil || e2 != nil || quota <= 0 || period <= 0 || math.IsInf(quota, 0) || math.IsNaN(quota) || math.IsInf(period, 0) || math.IsNaN(period) {
		return nil
	}
	n := quota / period
	if math.IsInf(n, 0) || n <= 0 {
		return nil
	}
	return &n
}

// Kernel cpusets are ordered, non-overlapping ranges. Count ranges directly,
// with no allocation proportional to a CPU ID supplied in an invalid file.
func countCPUSet(raw string) int {
	if raw == "" {
		return 0
	}
	total, previous := 0, -1
	for _, part := range strings.Split(raw, ",") {
		a, b, ranged := strings.Cut(part, "-")
		lo, err := strconv.Atoi(a)
		if err != nil || lo < 0 || lo <= previous {
			return 0
		}
		hi := lo
		if ranged {
			hi, err = strconv.Atoi(b)
		}
		if err != nil || hi < lo || hi > 1<<20 {
			return 0
		}
		total += hi - lo + 1
		previous = hi
	}
	return total
}

func applyPerformanceCPUCapacity(p *performancePoint) {
	cpu := p.CPU.System
	if cpu.QuotaCores != nil {
		p.CPUCapacity = math.Min(p.CPUCapacity, *cpu.QuotaCores)
	}
	if cpu.CPUSetCores > 0 {
		p.CPUCapacity = math.Min(p.CPUCapacity, float64(cpu.CPUSetCores))
	}
	periods, ok := cpu.Stats["nr_periods"]
	throttled, wasOK := cpu.Stats["nr_throttled"]
	p.CPUPeriods, p.ThrottlePeriods, p.ThrottleAvailable = periods, throttled, ok && wasOK
}
