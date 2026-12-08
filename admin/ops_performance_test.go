package admin

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http/httptest"
	"runtime/metrics"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestPerformanceRatesDistinguishCPUAllocationAndGC(t *testing.T) {
	before := performancePoint{At: time.Unix(100, 0), CPUAvailable: true, CPUSeconds: 10, AllocBytesTotal: 1 << 20, GCCycles: 100, GCCPUSeconds: 20, GoBusyCPUSeconds: 100, RequestsTotal: 50, ThrottleAvailable: true, CPUPeriods: 100, ThrottlePeriods: 10}
	next := performancePoint{At: before.At.Add(5 * time.Second), CPUAvailable: true, CPUSeconds: 27.7, AllocBytesTotal: 51 << 20, GCCycles: 102, GCCPUSeconds: 24, GoBusyCPUSeconds: 120, RequestsTotal: 60, ThrottleAvailable: true, CPUPeriods: 150, ThrottlePeriods: 15}
	derivePerformanceRates(&next, before)
	if math.Abs(next.CPUPercent-354) > .001 || next.AllocBytesPerSecond != 10<<20 || next.GCPerMinute != 24 || next.GCCPUPercent != 20 || next.RequestsPerSecond != 2 || next.ThrottledPeriodPercent != 10 {
		t.Fatalf("incorrect derived metrics: %+v", next)
	}
	reset := performancePoint{At: next.At.Add(time.Second), CPUAvailable: true, ThrottleAvailable: true}
	derivePerformanceRates(&reset, next)
	if reset.CPUPercent != 0 || reset.AllocBytesPerSecond != 0 || reset.GCCPUPercent != 0 || reset.RequestsPerSecond != 0 {
		t.Fatalf("counter reset became a spike: %+v", reset)
	}
}

func TestPerformanceRingRetentionAndIncrementalPolling(t *testing.T) {
	m := (&Handler{}).performanceMonitor()
	start := time.Unix(100, 0)
	for i := range performanceRetention + 10 {
		m.add(performancePoint{At: start.Add(time.Duration(i) * performanceInterval), CPUAvailable: true, CPUSeconds: float64(i)})
	}
	all := m.snapshot(performanceRetention)
	if len(all.Samples) != 720 || !all.Samples[0].At.Equal(start.Add(10*performanceInterval)) {
		t.Fatal("ring did not evict oldest points")
	}
	last := all.Samples[len(all.Samples)-1]
	if len(m.snapshotSince(720, last.At, m.instanceID).Samples) != 0 {
		t.Fatal("poll redelivered history")
	}
	if len(m.snapshotSince(720, last.At.Add(-performanceInterval), m.instanceID).Samples) != 1 {
		t.Fatal("poll lost newest sample")
	}
	if len(m.snapshotSince(720, last.At, "previous-process").Samples) != 720 {
		t.Fatal("restart must resend history")
	}
	all.Samples[0].HeapBytes = 999
	if m.snapshot(720).Samples[0].HeapBytes == 999 {
		t.Fatal("snapshot aliases ring")
	}
}

func TestPerformanceConcurrentSnapshotsAndWriter(t *testing.T) {
	m := (&Handler{}).performanceMonitor()
	var workers sync.WaitGroup
	workers.Add(3)
	for range 2 {
		go func() {
			defer workers.Done()
			for range 100 {
				_ = m.snapshot(20)
			}
		}()
	}
	go func() {
		defer workers.Done()
		for i := range 1000 {
			m.add(performancePoint{At: time.Unix(int64(i), 0)})
		}
	}()
	workers.Wait()
	if len(m.snapshot(0).Samples) != performanceRetention {
		t.Fatal("ring grew or lost points")
	}
}

func TestPerformancePauseHistogramUsesIntervalOnly(t *testing.T) {
	buckets := []float64{0, .001, .01, math.Inf(1)}
	if got := histogramIntervalP99(buckets, []uint64{1000, 10, 0}, []uint64{1000, 0, 0}); got != .01 {
		t.Fatalf("interval P99 = %v", got)
	}
	if histogramIntervalP99(buckets, []uint64{1000, 10, 0}, nil) != 0 {
		t.Fatal("first sample reported historical pauses")
	}
}

func TestPerformanceReportsStalledSamplerWithoutCollectingInRequest(t *testing.T) {
	h, router := performanceTestRouter()
	m := h.performanceMonitor()
	m.running.Store(true)
	m.add(performancePoint{At: time.Now().Add(-time.Minute), HeapBytes: 123})
	m.collectStarted.Store(time.Now().Add(-30 * time.Second).UnixNano())
	m.collectStage.Store(5)
	w := performanceTestRequest(router, "GET", "/api/admin/ops/performance", h.adminSecretEnv)
	var snapshot performanceSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snapshot); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 || !snapshot.Stale || snapshot.CollectingStage != "cache" || snapshot.CollectingMs < 29000 || len(snapshot.Samples) != 1 || snapshot.Samples[0].HeapBytes != 123 {
		t.Fatalf("stalled sampler must return last data plus diagnostics: %s", w.Body.String())
	}
}

func TestPerformanceRuntimeMetricsExist(t *testing.T) {
	m := (&Handler{}).performanceMonitor()
	metrics.Read(m.metricSamples)
	for _, sample := range m.metricSamples {
		if sample.Value.Kind() == metrics.KindBad {
			t.Errorf("unsupported metric %s", sample.Name)
		}
	}
}

func TestPerformanceSamplerIndependentAndStops(t *testing.T) {
	h := &Handler{} // no DB, logs, requests or open admin pages
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.StartPerformanceMonitor(ctx)
	h.StartPerformanceMonitor(ctx)
	m := h.performanceMonitor()
	deadline := time.After(2 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for len(m.snapshot(1).Samples) == 0 || len(m.spikes.snapshot(1, time.Time{}, "", false).Samples) == 0 {
		select {
		case <-deadline:
			t.Fatal("sampler did not run")
		case <-ticker.C:
		}
	}
	cancel()
	for m.running.Load() || m.spikes.running.Load() {
		select {
		case <-deadline:
			t.Fatal("sampler did not stop")
		case <-ticker.C:
		}
	}
	if len(m.snapshot(720).Samples) != 1 {
		t.Fatal("duplicate sampling loops")
	}
	if len(m.spikes.snapshot(0, time.Time{}, "", false).Samples) != 1 {
		t.Fatal("duplicate one-second sampling loops")
	}
}

func performanceTestRouter() (*Handler, *gin.Engine) {
	gin.SetMode(gin.TestMode)
	h := &Handler{adminSecretEnv: "performance-test-secret"}
	r := gin.New()
	h.RegisterRoutes(r)
	return h, r
}

func performanceTestRequest(r *gin.Engine, method, path, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if key != "" {
		req.Header.Set("X-Admin-Key", key)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestPerformanceRoutesRequireAdminAndValidatePolling(t *testing.T) {
	h, r := performanceTestRouter()
	for _, endpoint := range []struct{ method, path string }{{"GET", "/api/admin/ops/performance"}, {"GET", "/api/admin/ops/performance/export"}, {"POST", "/api/admin/ops/performance/capture"}} {
		for _, key := range []string{"", "ordinary-inference-key"} {
			w := performanceTestRequest(r, endpoint.method, endpoint.path, key)
			if w.Code != 401 {
				t.Fatalf("%s admitted non-admin: %d", endpoint.path, w.Code)
			}
		}
	}
	if w := performanceTestRequest(r, "GET", "/debug/pprof/", ""); w.Code != 404 {
		t.Fatalf("public profiler exposed: %d", w.Code)
	}
	h.performanceMonitor().add(performancePoint{At: time.Now().UTC(), HeapBytes: 123})
	w := performanceTestRequest(r, "GET", "/api/admin/ops/performance?limit=720", h.adminSecretEnv)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("valid poll: %d %s", w.Code, w.Body)
	}
	for _, query := range []string{"limit=721", "limit=0", "since=bad-date"} {
		if w := performanceTestRequest(r, "GET", "/api/admin/ops/performance?"+query, h.adminSecretEnv); w.Code != 400 {
			t.Errorf("accepted %s", query)
		}
	}
}

func TestPerformanceExportsAreReadableAndBounded(t *testing.T) {
	h, r := performanceTestRouter()
	h.performanceMonitor().collect(h)
	w := performanceTestRequest(r, "GET", "/api/admin/ops/performance/export", h.adminSecretEnv)
	reader, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot performanceSnapshot
	if err = json.NewDecoder(reader).Decode(&snapshot); err != nil {
		t.Fatal(err)
	}
	reader.Close()
	if len(snapshot.Samples) != 1 || !strings.Contains(w.Header().Get("Content-Disposition"), ".json.gz") {
		t.Fatal("missing export content")
	}
	w = performanceTestRequest(r, "POST", "/api/admin/ops/performance/capture?seconds=0", h.adminSecretEnv)
	if w.Code != 200 {
		t.Fatalf("capture: %d %s", w.Code, w.Body)
	}
	if w.Body.Len() > performanceBundleLimit {
		t.Fatal("oversized bundle")
	}
	archive, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]bool{}
	for _, file := range archive.File {
		entries[file.Name] = true
		f, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(file.Name, ".pprof") {
			profile, err := gzip.NewReader(bytes.NewReader(content))
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(profile)
			profile.Close()
			if err != nil || len(data) == 0 {
				t.Fatalf("invalid profile %s: %v", file.Name, err)
			}
		}
		if file.Name == "metrics.json" && !json.Valid(content) {
			t.Fatal("invalid metadata")
		}
	}
	for _, name := range []string{"heap.pprof", "goroutine.pprof", "metrics.json", "README.txt"} {
		if !entries[name] {
			t.Errorf("missing %s", name)
		}
	}
	if entries["cpu.pprof"] {
		t.Fatal("memory capture unexpectedly enabled CPU profiling")
	}
	if performanceCaptureBusy.Load() {
		t.Fatal("capture lease not released")
	}
}

func TestPerformanceCaptureCancellationAndForeignProfiler(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started, stopped := 0, 0
	start := func(io.Writer) error { started++; cancel(); return nil }
	stop := func() { stopped++ }
	if err := captureCPUProfile(ctx, time.Hour, io.Discard, start, stop); !errors.Is(err, context.Canceled) || started != 1 || stopped != 1 {
		t.Fatalf("cancel did not stop owned profiler: %v %d %d", err, started, stopped)
	}
	foreign := errors.New("another profiler running")
	err := captureCPUProfile(context.Background(), 0, io.Discard, func(io.Writer) error { return foreign }, stop)
	if !errors.Is(err, foreign) || stopped != 1 {
		t.Fatal("stopped another profiler")
	}
	h, r := performanceTestRouter()
	performanceCaptureBusy.Store(true)
	defer performanceCaptureBusy.Store(false)
	if w := performanceTestRequest(r, "POST", "/api/admin/ops/performance/capture", h.adminSecretEnv); w.Code != 409 {
		t.Fatalf("parallel capture accepted: %d", w.Code)
	}
}

func TestPerformanceProfileSizeCap(t *testing.T) {
	var buffer bytes.Buffer
	b := &performanceLimitedWriter{writer: &buffer, limit: 10}
	b.Write([]byte("12345"))
	n, err := b.Write([]byte("123456"))
	if n != 6 || err != nil || !b.overflow || buffer.Len() != 5 {
		t.Fatal("overflow must be flagged and discarded without blocking profiler")
	}
}

func BenchmarkPerformanceCollect(b *testing.B) {
	h := &Handler{}
	m := h.performanceMonitor()
	b.ReportAllocs()
	for b.Loop() {
		m.collect(h)
	}
}
