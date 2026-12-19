package admin

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/internal/perfmon"
)

func TestPerformanceMemoryMetricsAndCounterRates(t *testing.T) {
	var r performanceMemoryReader
	a := r.read()
	if !a.Available || a.GoManagedBytes == 0 || a.HeapObjects == 0 {
		t.Fatalf("invalid runtime memory: %+v", a)
	}
	a = performanceMemory{Available: true, FreedBytes: 100, AllocObjects: 100, HeapBytes: 100, GCAssistCPUSeconds: 2}
	b := performanceMemory{Available: true, FreedBytes: 150, AllocObjects: 120, HeapBytes: 80, GCAssistCPUSeconds: 3}
	deriveMemoryRates(&b, a, 5)
	if !b.RatesAvailable || b.FreedBytesPerSecond != 10 || b.AllocObjectsPerSecond != 4 || b.HeapGrowthBytesPerSecond != -4 || b.GCAssistCores != .2 {
		t.Fatalf("rates: %+v", b)
	}
	d := compareMemory(performanceMemoryBoundary{At: time.Unix(1, 0), Memory: a}, performanceMemoryBoundary{At: time.Unix(6, 0), Memory: b})
	if d.LiveComparable || d.Seconds != 5 {
		t.Fatal("no GC must not imply comparable retained heap")
	}
}

func TestPerformanceMemoryLinuxScopeAndUnavailable(t *testing.T) {
	files := map[string]string{
		"/proc/self/status": "VmRSS: 1024 kB\nVmSwap: 4 kB\nThreads: 12\nName: secret-name\n",
		"/proc/self/cgroup": "0::/tenant/group\n",
		"/proc/meminfo":     "MemTotal: 2048 kB\nMemAvailable: 100 kB\nSwapFree: 1 kB\n",
		"/proc/self/io":     "read_bytes: 4096\nwrite_bytes: 2048\n",
		"/sys/fs/cgroup/tenant/group/memory.current":  "1000",
		"/sys/fs/cgroup/tenant/group/memory.max":      "2000",
		"/sys/fs/cgroup/tenant/group/memory.high":     "max",
		"/sys/fs/cgroup/tenant/group/memory.stat":     "anon 600\nfile 300\nsock 100\nsecret 50",
		"/sys/fs/cgroup/tenant/group/memory.events":   "high 10\noom 3\noom_kill 1",
		"/sys/fs/cgroup/tenant/group/memory.pressure": "some avg10=2.15 avg60=1.00 total=2000\nfull avg10=0.50 total=1000\n",
	}
	read := func(p string) ([]byte, error) {
		if v, ok := files[p]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	}
	got := readLinuxPerformanceMemory(read)
	if got.Scope != "cgroup_v2" || got.Process["VmRSS"] != 1<<20 || got.Process["Threads"] != 12 || got.Cgroup["current"] != 1000 || got.Cgroup["memory.max"] != 2000 || got.Cgroup["sock"] != 100 || got.Events["oom_kill"] != 1 || got.Pressure["full_avg10"] != .5 {
		t.Fatalf("bad parsed memory: %+v", got)
	}
	if _, ok := got.Cgroup["memory.high"]; ok {
		t.Fatal("unlimited high treated as zero")
	}
	data, _ := json.Marshal(got)
	if strings.Contains(string(data), "secret") || strings.Contains(string(data), "tenant") {
		t.Fatal("non-whitelisted process/cgroup identifiers exported")
	}
	missing := readLinuxPerformanceMemory(func(string) ([]byte, error) { return nil, os.ErrNotExist })
	if len(missing.Unavailable) == 0 || missing.Cgroup != nil || missing.Pressure != nil {
		t.Fatalf("missing counters look available: %+v", missing)
	}
}

func TestPerformanceCounterFilesAreBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "counter")
	if err := os.WriteFile(p, bytes.Repeat([]byte("a"), 33<<10), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPerformanceCounterFile(p); err == nil {
		t.Fatal("unbounded counter file accepted")
	}
	if _, err := json.Marshal(parseMemoryPressure([]byte("some avg10=NaN total=+Inf"))); err != nil {
		t.Fatal("non-finite pressure escaped parser")
	}
}

func TestPerformanceProfileLowMemoryGuard(t *testing.T) {
	for _, s := range []performanceSystemMemory{
		{Cgroup: map[string]uint64{"current": 100 << 20, "memory.max": 128 << 20}},
		{Cgroup: map[string]uint64{"current": 200 << 20, "memory.max": 128 << 20}},
		{Host: map[string]uint64{"MemAvailable": 32 << 20}},
	} {
		if performanceProfileHeadroom(s) == "" {
			t.Fatal("insufficient memory must omit expensive profiles")
		}
	}
	if performanceProfileHeadroom(performanceSystemMemory{}) != "" {
		t.Fatal("unknown headroom treated as zero")
	}
	if performanceProfileHeadroom(performanceSystemMemory{Cgroup: map[string]uint64{"current": 100 << 20, "memory.max": 256 << 20}}) != "" {
		t.Fatal("adequate headroom denied")
	}
}

func TestPerformanceSnapshotStreamingJSONPreservesSchema(t *testing.T) {
	h := &Handler{}
	m := h.performanceMonitor()
	m.collect(h)
	m.collect(h)
	s := m.snapshot(720)
	s.MemoryEvidence = memoryEvidenceFor(s.Samples[1])
	var b bytes.Buffer
	if err := writePerformanceSnapshot(&b, s); err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	d, _ := json.Marshal(s)
	_ = json.Unmarshal(d, &want)
	if !reflect.DeepEqual(got, want) {
		t.Fatal("streamed snapshot changed JSON")
	}
}

func TestPerformanceMemoryComparisonBundle(t *testing.T) {
	h, r := performanceTestRouter()
	h.performanceMonitor().collect(h)
	forced := []metrics.Sample{{Name: "/gc/cycles/forced:gc-cycles"}}
	metrics.Read(forced)
	beforeForced := forced[0].Value.Uint64()
	mutex := runtime.SetMutexProfileFraction(-1)
	w := performanceTestRequest(r, "POST", "/api/admin/ops/performance/capture?seconds=5&cpu=false", h.adminSecretEnv)
	if w.Code != 200 {
		t.Fatalf("comparison capture: %d %s", w.Code, w.Body)
	}
	metrics.Read(forced)
	if forced[0].Value.Uint64() != beforeForced || runtime.SetMutexProfileFraction(-1) != mutex {
		t.Fatal("memory capture changed GC or lock profiling")
	}
	archive, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]bool{}
	for _, file := range archive.File {
		entries[file.Name] = true
		if file.Name == "metrics.json" {
			f, _ := file.Open()
			defer f.Close()
			var v struct {
				WindowSeconds int                       `json:"window_seconds"`
				CPUSeconds    int                       `json:"cpu_seconds"`
				Comparison    memoryComparison          `json:"memory_comparison"`
				Start         performanceMemoryBoundary `json:"window_start"`
				End           performanceMemoryBoundary `json:"window_end"`
				Profiles      []performanceProfileInfo  `json:"profiles"`
				History       performanceSnapshot       `json:"history"`
			}
			if err := json.NewDecoder(f).Decode(&v); err != nil {
				t.Fatal(err)
			}
			if v.WindowSeconds != 5 || v.CPUSeconds != 0 || v.Comparison.Seconds < 5 || !v.Start.Memory.Available || v.End.At.Before(v.Start.At) || len(v.Profiles) != 4 || v.History.Version != 2 {
				t.Fatalf("incomplete capture metadata: %+v", v)
			}
		}
	}
	for _, name := range []string{"heap-before.pprof", "heap.pprof", "goroutine-before.pprof", "goroutine.pprof", "metrics.json"} {
		if !entries[name] {
			t.Errorf("missing %s", name)
		}
	}
	if entries["cpu.pprof"] {
		t.Fatal("memory comparison enabled CPU profiler")
	}
	if output := os.Getenv("CODEX_PERFORMANCE_TEST_BUNDLE"); output != "" {
		if err := os.WriteFile(output, w.Body.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPerformanceMemoryCaptureCancelCleansFilesAndLease(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
	h, r := performanceTestRouter()
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest("POST", "/api/admin/ops/performance/capture?seconds=5&cpu=false", nil).WithContext(ctx)
	req.Header.Set("X-Admin-Key", h.adminSecretEnv)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != 499 || performanceCaptureBusy.Load() {
		t.Fatalf("canceled capture: %d busy=%v", w.Code, performanceCaptureBusy.Load())
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Fatalf("temporary files survived cancel: %v %v", files, err)
	}
	performanceCaptureBusy.Store(true)
	defer performanceCaptureBusy.Store(false)
	if w := performanceTestRequest(r, "GET", "/api/admin/ops/performance/export", h.adminSecretEnv); w.Code != 409 {
		t.Fatal("concurrent download accepted")
	}
}

func TestPerformanceCPUFileCaptureIncludesPairedMemory(t *testing.T) {
	h, r := performanceTestRouter()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); cpuDiagnosticTestBurn(stop) }()
	defer func() { close(stop); <-done }()
	w := performanceTestRequest(r, "POST", "/api/admin/ops/performance/capture?seconds=5", h.adminSecretEnv)
	if w.Code != 200 {
		t.Fatalf("CPU capture failed: %d %s", w.Code, w.Body)
	}
	archive, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, f := range archive.File {
		files[f.Name] = true
		if f.Name == "metrics.json" {
			entry, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			var metadata struct {
				CPU   cpuComparison             `json:"cpu_comparison"`
				Start performanceMemoryBoundary `json:"window_start"`
				End   performanceMemoryBoundary `json:"window_end"`
			}
			err = json.NewDecoder(entry).Decode(&metadata)
			entry.Close()
			if err != nil {
				t.Fatal(err)
			}
			if metadata.CPU.Seconds < 5 || metadata.CPU.ResponseWork[0].Calls == 0 {
				t.Fatalf("missing aligned CPU evidence: %+v", metadata.CPU)
			}
			// The process counters are implemented on Linux and Windows. The
			// profiler and paired memory capture also run on other platforms.
			supportsProcessTimes := runtime.GOOS == "linux" || runtime.GOOS == "windows"
			if metadata.CPU.ProcessAvailable != supportsProcessTimes {
				t.Fatalf("process counters on %s: available=%v", runtime.GOOS, metadata.CPU.ProcessAvailable)
			}
			if supportsProcessTimes && (metadata.CPU.ProcessCPUSeconds <= 0 || metadata.End.CPU.Process.UserSeconds < metadata.Start.CPU.Process.UserSeconds) {
				t.Fatalf("invalid process CPU measurements: %+v", metadata.CPU)
			}
		}
	}
	for _, name := range []string{"heap-before.pprof", "heap.pprof", "cpu.pprof", "goroutine-before.pprof", "goroutine.pprof"} {
		if !files[name] {
			t.Errorf("missing %s", name)
		}
	}
	if performanceCaptureBusy.Load() || perfmon.ResponseWorkSnapshot()[0].Enabled {
		t.Fatal("CPU lease not released")
	}
	if output := os.Getenv("CODEX_CPU_TEST_BUNDLE"); output != "" {
		if err := os.WriteFile(output, w.Body.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

var cpuDiagnosticTestSink atomic.Uint64

// A named, observable hot loop verifies that the downloaded profile can point
// back to the function consuming CPU, not just report high aggregate usage.
//
//go:noinline
func cpuDiagnosticTestBurn(stop <-chan struct{}) {
	x := uint64(12345)
	for {
		select {
		case <-stop:
			cpuDiagnosticTestSink.Store(x)
			return
		default:
		}
		for range 100000 {
			x = x*6364136223846793005 + 1442695040888963407
			x ^= x >> 17
		}
		perfmon.RecordResponseWork(perfmon.ResponseIdentityProjection, 2048)
	}
}

func TestPerformanceBundleOmitsOverflowWithoutKeepingProfileInMemory(t *testing.T) {
	b, err := newPerformanceBundle()
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	err = b.profile(context.Background(), "large.pprof", func(w io.Writer) error {
		chunk := make([]byte, 32<<10)
		for range performanceProfileLimit/len(chunk) + 1 {
			if _, err := w.Write(chunk); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil || len(b.omissions) != 1 || b.profiles[0].Omitted == "" {
		t.Fatal("oversize profile was not omitted")
	}
	if info, err := b.scratch.Stat(); err != nil || info.Size() > performanceProfileLimit {
		t.Fatal("profile file exceeded limit")
	}
	name := b.file.Name()
	b.close()
	if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("temporary archive not removed")
	}
}

func BenchmarkPerformanceFullHistoryExport(b *testing.B) {
	h := &Handler{}
	m := h.performanceMonitor()
	m.collect(h)
	p := m.snapshot(1).Samples[0]
	for range performanceRetention {
		m.add(p)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := writePerformanceSnapshot(io.Discard, m.snapshot(720)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPerformanceLinuxMemoryCounters(b *testing.B) {
	if runtime.GOOS != "linux" {
		b.Skip("real procfs/cgroup overhead requires Linux")
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = readPerformanceSystemMemory()
	}
}
