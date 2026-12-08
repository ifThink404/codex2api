package admin

import (
	"fmt"
	"io"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
)

type performanceSystemMemory struct {
	Scope       string             `json:"scope"`
	Process     map[string]uint64  `json:"process,omitempty"`
	Host        map[string]uint64  `json:"host,omitempty"`
	IO          map[string]uint64  `json:"io,omitempty"`
	Cgroup      map[string]uint64  `json:"cgroup,omitempty"`
	Events      map[string]uint64  `json:"events,omitempty"`
	Pressure    map[string]float64 `json:"pressure,omitempty"`
	Unavailable []string           `json:"unavailable,omitempty"`
}

// Read a fixed whitelist of small kernel counter files. No smaps walk, fd
// enumeration, process listing, environment, network addresses or file paths.
func readPerformanceCounterFile(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 32<<10+1))
	if err != nil || len(b) > 32<<10 {
		return nil, fmt.Errorf("counter file unavailable or oversized")
	}
	return b, nil
}

func readPerformanceSystemMemory() performanceSystemMemory {
	if runtime.GOOS != "linux" {
		return performanceSystemMemory{Scope: "unsupported", Unavailable: []string{"linux_memory_counters"}}
	}
	return readLinuxPerformanceMemory(readPerformanceCounterFile)
}

func selectedCounters(raw []byte, keys ...string) map[string]uint64 {
	values := make(map[string]uint64, len(keys))
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		name := strings.TrimSuffix(f[0], ":")
		for _, key := range keys {
			if key != name {
				continue
			}
			n, err := strconv.ParseUint(f[1], 10, 64)
			if err == nil {
				if len(f) > 2 && f[2] == "kB" {
					n *= 1024
				}
				values[key] = n
			}
			break
		}
	}
	return values
}

func readLinuxPerformanceMemory(read func(string) ([]byte, error)) performanceSystemMemory {
	out := performanceSystemMemory{Scope: "process_host"}
	group := func(name, file string, keys ...string) map[string]uint64 {
		raw, err := read(file)
		if err != nil {
			out.Unavailable = append(out.Unavailable, name)
			return nil
		}
		return selectedCounters(raw, keys...)
	}
	out.Process = group("process", "/proc/self/status", "VmRSS", "RssAnon", "RssFile", "RssShmem", "VmSwap", "VmHWM", "Threads")
	out.Host = group("host", "/proc/meminfo", "MemTotal", "MemAvailable", "SwapTotal", "SwapFree")
	out.IO = group("io", "/proc/self/io", "rchar", "wchar", "read_bytes", "write_bytes", "syscr", "syscw")
	base := "/sys/fs/cgroup"
	// Unified cgroups may be mounted at the host root or at the container's
	// own namespace root. Never read a path outside the fixed cgroup mount.
	if raw, err := read("/proc/self/cgroup"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "0::/") {
				candidate := path.Join(base, path.Clean("/"+strings.TrimPrefix(line, "0::/")))
				if _, err := read(candidate + "/memory.current"); err == nil {
					base = candidate
				}
				break
			}
		}
	}
	if raw, err := read(base + "/memory.current"); err == nil {
		out.Scope = "cgroup_v2"
		out.Cgroup = make(map[string]uint64)
		if n, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64); err == nil {
			out.Cgroup["current"] = n
		}
		for _, name := range []string{"memory.max", "memory.high", "memory.swap.current", "memory.swap.max"} {
			raw, err := read(base + "/" + name)
			if err != nil {
				out.Unavailable = append(out.Unavailable, name)
				continue
			}
			if strings.TrimSpace(string(raw)) == "max" {
				continue
			} // absent limit means unlimited/unavailable, never zero.
			if n, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64); err == nil {
				out.Cgroup[name] = n
			}
		}
		for k, v := range group("memory.stat", base+"/memory.stat", "anon", "file", "kernel", "kernel_stack", "pagetables", "sock", "shmem", "slab", "file_dirty", "file_writeback", "pgfault", "pgmajfault") {
			out.Cgroup[k] = v
		}
		out.Events = group("memory.events", base+"/memory.events", "low", "high", "max", "oom", "oom_kill", "oom_group_kill")
		if raw, err := read(base + "/memory.pressure"); err == nil {
			out.Pressure = parseMemoryPressure(raw)
		} else {
			out.Unavailable = append(out.Unavailable, "memory.pressure")
		}
	} else {
		out.Unavailable = append(out.Unavailable, "cgroup_v2_memory")
		// Existing container fields keep the v1 usage/limit fallback. Host PSI
		// is explicitly distinguished from per-cgroup pressure.
		if raw, err := read("/proc/pressure/memory"); err == nil {
			out.Pressure = parseMemoryPressure(raw)
			out.Scope = "process_host_pressure"
		} else {
			out.Unavailable = append(out.Unavailable, "host_memory.pressure")
		}
	}
	return out
}

func parseMemoryPressure(raw []byte) map[string]float64 {
	out := make(map[string]float64, 4)
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || (f[0] != "some" && f[0] != "full") {
			continue
		}
		for _, field := range f[1:] {
			key, value, ok := strings.Cut(field, "=")
			if !ok || (key != "avg10" && key != "total") {
				continue
			}
			if n, err := strconv.ParseFloat(value, 64); err == nil && n >= 0 && n < 1e30 {
				out[f[0]+"_"+key] = n
			}
		}
	}
	return out
}
