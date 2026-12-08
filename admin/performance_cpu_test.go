package admin

import (
	"context"
	"encoding/json"
	"math"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/internal/perfmon"
)

func TestPerformanceCPUCancellationStopsResponseCounters(t *testing.T) {
	h, r := performanceTestRouter()
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest("POST", "/api/admin/ops/performance/capture?seconds=5", nil).WithContext(ctx)
	req.Header.Set("X-Admin-Key", h.adminSecretEnv)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != 499 || perfmon.ResponseWorkSnapshot()[0].Enabled || performanceCaptureBusy.Load() {
		t.Fatalf("CPU cancellation leaked work capture: %d", w.Code)
	}
}

func TestPerformanceCPUClassesAndRates(t *testing.T) {
	var r performanceCPUReader
	got := r.read()
	for _, class := range got.Classes {
		if !class.Available || class.RatesAvailable {
			t.Fatalf("bad first class: %+v", class)
		}
	}
	a := performanceCPU{Process: performanceProcessTimes{Available: true, ResourcesAvailable: true, UserSeconds: 10, SystemSeconds: 5, VoluntarySwitches: 20, ForcedSwitches: 10}}
	b := performanceCPU{Process: performanceProcessTimes{Available: true, ResourcesAvailable: true, UserSeconds: 18, SystemSeconds: 7, VoluntarySwitches: 40, ForcedSwitches: 14}}
	a.Classes[0] = performanceCPUClass{Name: "user", Available: true, Seconds: 100}
	b.Classes[0] = performanceCPUClass{Name: "user", Available: true, Seconds: 120}
	x, y := 2.0, 12.0
	a.System = performanceSystemCPU{Scope: "cgroup_v2", ThrottledSeconds: &x, Pressure: map[string]float64{"some_total": 1e6}}
	b.System = performanceSystemCPU{Scope: "cgroup_v2", ThrottledSeconds: &y, Pressure: map[string]float64{"some_total": 2e6}}
	deriveCPURates(&b, a, 4)
	if !b.RatesAvailable || b.UserCores != 2 || b.SystemCores != .5 || b.VoluntaryPerSec != 5 || b.ForcedPerSec != 1 || b.Classes[0].Cores != 5 || b.ThrottledPerSec != 2.5 || b.PressurePercent != 25 {
		t.Fatalf("wrong rates: %+v", b)
	}
	reset := performanceCPU{Process: performanceProcessTimes{Available: true}}
	deriveCPURates(&reset, b, 4)
	if reset.RatesAvailable || reset.UserCores != 0 {
		t.Fatal("reset produced a rate")
	}
	b.System.identity[0] = 1
	b.ThrottleRatesOK, b.PressureRatesOK = false, false
	deriveCPURates(&b, a, 4)
	if b.ThrottleRatesOK || b.PressureRatesOK {
		t.Fatal("compared different cgroups")
	}
}

func TestPerformanceCPULinuxCountersAndScope(t *testing.T) {
	files := map[string]string{
		"/proc/self/cgroup":                                  "0::/tenant/secret\n",
		"/sys/fs/cgroup/tenant/secret/cpu.stat":              "usage_usec 5000000\nuser_usec 4000000\nsystem_usec 1000000\nnr_periods 50\nnr_throttled 20\nthrottled_usec 6000000\nprivate 20",
		"/sys/fs/cgroup/tenant/secret/cpu.max":               "250000 100000",
		"/sys/fs/cgroup/tenant/secret/cpuset.cpus.effective": "1-2,5-8",
		"/sys/fs/cgroup/tenant/secret/cpu.pressure":          "some avg10=12.5 total=1000000\nfull avg10=2 total=200000",
	}
	read := func(name string) ([]byte, error) {
		if v, ok := files[name]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	}
	p := readLinuxPerformanceCPU(read)
	if p.Scope != "cgroup_v2" || p.PressureScope != "cgroup_v2" || p.QuotaCores == nil || *p.QuotaCores != 2.5 || p.CPUSetCores != 6 || p.ThrottledSeconds == nil || *p.ThrottledSeconds != 6 || p.Pressure["some_avg10"] != 12.5 {
		t.Fatalf("bad parsed cpu: %+v", p)
	}
	data, _ := json.Marshal(p)
	if strings.Contains(string(data), "secret") || strings.Contains(string(data), "private") {
		t.Fatal("exported non-whitelisted identity/counter")
	}
	point := performancePoint{CPU: performanceCPU{System: p}, CPUCapacity: 16}
	applyPerformanceCPUCapacity(&point)
	if point.CPUCapacity != 2.5 || !point.ThrottleAvailable || point.CPUPeriods != 50 {
		t.Fatalf("bad legacy mapping: %+v", point)
	}
	delete(files, "/sys/fs/cgroup/tenant/secret/cpu.pressure")
	files["/proc/pressure/cpu"] = "some avg10=30 total=2000000"
	if p = readLinuxPerformanceCPU(read); p.PressureScope != "host" {
		t.Fatal("host PSI mislabeled as container")
	}
	v1 := map[string]string{"/sys/fs/cgroup/cpu/cpu.stat": "nr_periods 10\nnr_throttled 2\nthrottled_time 3000000000", "/sys/fs/cgroup/cpu/cpu.cfs_quota_us": "200000", "/sys/fs/cgroup/cpu/cpu.cfs_period_us": "100000"}
	p = readLinuxPerformanceCPU(func(name string) ([]byte, error) {
		if v, ok := v1[name]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	})
	if p.Scope != "cgroup_v1" || p.ThrottledSeconds == nil || *p.ThrottledSeconds != 3 || p.QuotaCores == nil || *p.QuotaCores != 2 {
		t.Fatalf("v1 units: %+v", p)
	}
	missing := readLinuxPerformanceCPU(func(string) ([]byte, error) { return nil, os.ErrNotExist })
	if missing.Stats != nil || missing.QuotaCores != nil || len(missing.Unavailable) == 0 {
		t.Fatal("missing CPU counters looked available")
	}
}

func TestPerformanceCPUBoundedParsers(t *testing.T) {
	for raw, want := range map[string]int{"0": 1, "0-3,6,9-10": 7, "": 0, "0-1000000000": 0, "1,1": 0, "3-1": 0, "-1": 0, "1,": 0} {
		if got := countCPUSet(raw); got != want {
			t.Errorf("%q=%d want %d", raw, got, want)
		}
	}
	for _, raw := range []string{"max 100000", "-1 100000", "NaN 1", "+Inf 1", "1 0", "1 1e-320", ""} {
		if parseCPUQuota(strings.Fields(raw)) != nil {
			t.Fatalf("bad quota accepted: %s", raw)
		}
	}
}

func TestPerformanceCPUWindowWorkAndEvidence(t *testing.T) {
	a := performanceMemoryBoundary{At: time.Unix(1, 0), CPU: performanceCPU{Process: performanceProcessTimes{Available: true, UserSeconds: 3, SystemSeconds: 1}}}
	b := performanceMemoryBoundary{At: time.Unix(6, 0), CPU: performanceCPU{Process: performanceProcessTimes{Available: true, UserSeconds: 6, SystemSeconds: 3}}}
	a.ResponseWork[0] = perfmon.ResponseWorkStats{Name: "projection", Enabled: true, Calls: 10, InputBytes: 1000}
	b.ResponseWork[0] = perfmon.ResponseWorkStats{Name: "projection", Enabled: true, Calls: 40, InputBytes: 7000}
	a.Stages = []perfmon.StageStats{{Name: "work", Calls: 1, WallNanos: 100}}
	b.Stages = []perfmon.StageStats{{Name: "work", Calls: 3, WallNanos: 500}}
	got := compareCPU(a, b)
	instant := b
	instant.At = a.At.Add(time.Millisecond)
	if compareCPU(a, instant).ProcessAvailable {
		t.Fatal("instant memory snapshot invented an average CPU rate")
	}
	if !got.ProcessAvailable || math.Abs(got.AverageCores-1) > .001 || got.ProcessCPUSeconds != 5 || got.ResponseWork[0].Calls != 30 || got.ResponseWork[0].InputBytes != 6000 || got.Stages[0].WallNanos != 400 {
		t.Fatalf("wrong window: %+v", got)
	}
	p := performancePoint{CPU: got.Detail, CPUCores: 1}
	evidence := cpuEvidenceFor(p)
	if len(evidence) != 2 || evidence[1].Code != "system_cpu_share" {
		t.Fatalf("wrong evidence: %+v", evidence)
	}
	if got := cpuEvidenceFor(performancePoint{}); len(got) != 1 || got[0].Code != "cpu_baseline_unavailable" {
		t.Fatal("missing baseline not marked")
	}
}

func BenchmarkPerformanceLinuxCPUCounters(b *testing.B) {
	read := func(name string) ([]byte, error) {
		switch {
		case strings.HasSuffix(name, "cpu.stat"):
			return []byte("nr_periods 100\nnr_throttled 1\nthrottled_usec 100\nusage_usec 10000"), nil
		case strings.HasSuffix(name, "cpu.max"):
			return []byte("400000 100000"), nil
		case strings.HasSuffix(name, "cpuset.cpus.effective"):
			return []byte("0-7"), nil
		case strings.HasSuffix(name, "cpu.pressure"):
			return []byte("some avg10=1 total=20"), nil
		}
		return nil, os.ErrNotExist
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = readLinuxPerformanceCPU(read)
	}
}
