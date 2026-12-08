package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/codex2api/internal/perfmon"
	"github.com/gin-gonic/gin"
)

func TestPerformanceHostCPUAccountingAndBounds(t *testing.T) {
	var reader performanceHostReader
	before := reader.parse(strings.NewReader("cpu 100 20 30 200 40 5 5 0 80 10\ncpu0 1\ncpu1 1\nintr " + strings.Repeat("0 ", 10000)))
	after := reader.parse(strings.NewReader("cpu 120 20 40 250 50 5 5 10 100 10\ncpu0 1\ncpu1 1\nintr 1\n"))
	delta, total, ok := performanceHostDelta(after, before)
	if !ok || total != 100 || delta[0] != 20 || after.CPUs != 2 {
		t.Fatalf("guest double counted, CPU count wrong or long IRQ line rejected: %v %v %+v", delta, total, after)
	}
	regressed := after
	regressed.Ticks[4] = before.Ticks[4] - 1
	if _, _, ok := performanceHostDelta(regressed, before); ok {
		t.Fatal("decreasing iowait must not underflow")
	}
	after.CPUs = 3
	if _, _, ok := performanceHostDelta(after, before); ok {
		t.Fatal("CPU hotplug interval must be unavailable")
	}
	for _, input := range []string{"", "cpu bad 2 3 4\ncpu0 1\n", "cpu 18446744073709551616 2 3 4\ncpu0 1\n", "cpu 1 2 3 4\n", "cpu 1 2 3 4\ncpu0 " + strings.Repeat("9", 5000), "cpu 1 2 3 4\n" + strings.Repeat("cpu0 1\n", 4097)} {
		if got := reader.parse(strings.NewReader(input)); got.Available {
			t.Fatalf("malformed/truncated/oversized CPU data accepted (length %d)", len(input))
		}
	}
}

func TestPerformanceSpikeRatesUseHostDenominatorAndGaps(t *testing.T) {
	before := performanceSpikeRaw{at: time.Now(), host: performanceHostTicks{Available: true, CPUs: 8, Ticks: [8]uint64{100, 0, 0, 100}}, process: performanceProcessTimes{Available: true, UserSeconds: 10, SystemSeconds: 2}, alloc: 100, gcCycles: 1, gcCPU: 2, activity: perfmon.ActivityStats{Started: 10}}
	now := before
	now.at = before.at.Add(time.Second)
	now.host.Ticks = [8]uint64{130, 0, 10, 150, 5, 0, 0, 5}
	now.process.UserSeconds, now.process.SystemSeconds = 11, 2.6
	now.alloc, now.gcCycles, now.gcCPU, now.activity.Started = 1124, 2, 2.2, 14
	p := derivePerformanceSpike(now, before)
	if !p.HostAvailable || p.HostBusyPercent != 40 || p.HostNonIdlePercent != 50 || p.HostIOWaitPercent != 5 || p.HostStealPercent != 5 || math.Abs(p.ProcessHostPercent-20) > .001 || math.Abs(p.ProcessCores-1.6) > .001 || p.RequestsPerSecond != 4 || p.AllocBytesPerSecond != 1024 || p.GCCycles != 1 {
		t.Fatalf("mixed host/process denominators or incorrect deltas: %+v", p)
	}
	for _, elapsed := range []time.Duration{0, -time.Second, 10 * time.Second} {
		now.at = before.at.Add(elapsed)
		got := derivePerformanceSpike(now, before)
		if !got.Gap || got.HostAvailable || got.ProcessAvailable || got.RequestsPerSecond != 0 {
			t.Fatal("missing or delayed interval fabricated a spike")
		}
	}
	now.at = before.at.Add(time.Second)
	now.process.UserSeconds = 0
	now.host.Ticks[4] = 0
	now.alloc, now.gcCycles, now.gcCPU, now.activity.Started = 0, 0, 0, 0
	p = derivePerformanceSpike(now, before)
	if p.ProcessAvailable || p.ProcessCores != 0 || p.AllocBytesPerSecond != 0 || p.RequestsPerSecond != 0 || p.GCCycles != 0 || p.GCCores != 0 {
		t.Fatal("reset became a spike")
	}
}

func spikeTestPoint(second int, host, process float64) performanceSpikePoint {
	return performanceSpikePoint{At: time.Unix(1800000000+int64(second), 0).UTC(), IntervalSeconds: 1, HostAvailable: true, HostCPUs: 8, HostNonIdlePercent: host, HostBusyPercent: host, ProcessAvailable: true, ProcessShareAvailable: true, ProcessHostPercent: process, ProcessCores: process * 8 / 100}
}

func TestPerformanceSpikeCapturesBriefOscillationWithContextAndCooldown(t *testing.T) {
	m := &performanceSpikeMonitor{instanceID: "test"}
	for i := range 10 {
		m.add(spikeTestPoint(i, 20, 10), time.Time{})
	}
	for i := 10; i < 14; i++ {
		m.add(spikeTestPoint(i, 45, 30), time.Time{})
	}
	for i := 14; i < 18; i++ {
		m.add(spikeTestPoint(i, 20, 10), time.Time{})
	}
	for i := 18; i < 21; i++ {
		m.add(spikeTestPoint(i, 50, 35), time.Time{})
	}
	for i := 21; i <= 30; i++ {
		m.add(spikeTestPoint(i, 20, 10), time.Time{})
	}
	s := m.snapshot(0, time.Time{}, "", true)
	if len(s.Events) != 1 {
		t.Fatal("nearby oscillations should merge")
	}
	e := s.Events[0]
	if e.Active || len(e.Samples) != 31 || e.Samples[0].At != spikeTestPoint(0, 0, 0).At || e.Peak.HostNonIdlePercent != 50 || e.Baseline.HostNonIdlePercent != 20 || e.Signals[0] != "process_correlated" {
		t.Fatalf("lost pre/post window or incorrect attribution: %+v", e)
	}
	for i := 31; i < 60; i++ {
		m.add(spikeTestPoint(i, 95, 35), time.Time{})
	}
	if m.eventCount != 1 {
		t.Fatal("cooldown failed")
	}
	m.add(spikeTestPoint(60, 95, 35), time.Time{})
	if m.eventCount != 2 {
		t.Fatal("cooldown never expired")
	}
	// An old snapshot must remain immutable while sampling continues.
	e.Samples[0].HostNonIdlePercent = 999
	if m.snapshot(0, time.Time{}, "", true).Events[1].Samples[0].HostNonIdlePercent == 999 {
		t.Fatal("event aliases mutable ring")
	}
}

func TestPerformanceSpikeGapWarmupBoundedEventsAndPolling(t *testing.T) {
	m := &performanceSpikeMonitor{instanceID: "test"}
	for i := range 10 {
		m.add(spikeTestPoint(i, 20, 10), time.Time{})
	}
	gap := spikeTestPoint(10, 99, 99)
	gap.Gap = true
	m.add(gap, time.Time{})
	for i := 11; i < 21; i++ {
		m.add(spikeTestPoint(i, 95, 30), time.Time{})
	}
	if m.eventCount != 0 {
		t.Fatal("gap skipped warmup")
	}
	for i := 21; i < 2000; i++ {
		m.add(spikeTestPoint(i, 95, 30), time.Time{})
	}
	all := m.snapshot(0, time.Time{}, "", true)
	if len(all.Samples) != 600 || len(all.Events) != 8 || all.Samples[0].At != spikeTestPoint(1400, 0, 0).At {
		t.Fatal("unbounded history or event retention")
	}
	for _, e := range all.Events {
		if len(e.Samples) > performanceSpikeWindow {
			t.Fatal("unbounded event window")
		}
		if !e.Active && !e.Truncated {
			t.Fatal("sustained high load should hit window cap")
		}
	}
	last := all.Samples[len(all.Samples)-1].At
	if len(m.snapshot(0, last, "test", false).Samples) != 0 || len(m.snapshot(0, last.Add(-time.Second), "test", false).Samples) != 1 || len(m.snapshot(0, last, "another-instance", false).Samples) != 600 {
		t.Fatal("incremental poll or instance restart incorrect")
	}
	if m.snapshot(0, last, "test", false).Events[0].Samples != nil {
		t.Fatal("live poll copied full event windows")
	}
}

func TestPerformanceSpikeAttributionDoesNotConfuseMachineWithProcess(t *testing.T) {
	b := performanceSpikeBaseline{HostCPUs: 8, HostNonIdlePercent: 20, ProcessShareAvailable: true, ProcessHostPercent: 5}
	p := spikeTestPoint(1, 50, 6)
	if s := performanceSpikeSignals(b, p); s[0] != "outside_process" {
		t.Fatal(s)
	}
	p.HostIOWaitPercent, p.HostStealPercent, p.GCCores, p.RequestsPerSecond, p.DiagnosticsActive = 10, 6, .3, 10, true
	if s := performanceSpikeSignals(b, p); !reflect.DeepEqual(s, []string{"outside_process", "iowait", "steal", "gc", "requests", "diagnostics"}) {
		t.Fatal(s)
	}
	p.ProcessShareAvailable = false
	if s := performanceSpikeSignals(b, p); s[0] != "unavailable" {
		t.Fatal(s)
	}
	p.ProcessShareAvailable = true
	p.HostCPUs = 4
	if s := performanceSpikeSignals(b, p); s[0] != "unavailable" {
		t.Fatal("CPU hotplug changed the denominator", s)
	}
}

func TestPerformanceSpikeExportKeepsWindowsAndExistingSchema(t *testing.T) {
	m := &performanceSpikeMonitor{instanceID: "test"}
	for i := range 10 {
		m.add(spikeTestPoint(i, 20, 5), time.Time{})
	}
	m.add(spikeTestPoint(10, 50, 30), time.Time{})
	short := m.snapshot(0, time.Time{}, "", true)
	s := performanceSnapshot{Version: 2, ShortCPU: &short, Samples: []performancePoint{{At: time.Now().UTC()}}}
	var buf bytes.Buffer
	if err := writePerformanceSnapshot(&buf, s); err != nil {
		t.Fatal(err)
	}
	var decoded performanceSnapshot
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s, decoded) {
		t.Fatal("streaming export changed snapshot")
	}
	if err := writePerformanceSpikeSnapshot(failingSpikeWriter{}, short); err == nil {
		t.Fatal("write error swallowed")
	}
}

type failingSpikeWriter struct{}

func (failingSpikeWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestPerformanceSpikeAPIValidatesAndReturnsSelectedEvent(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{}
	m := &h.performanceMonitor().spikes
	for i := range 10 {
		m.add(spikeTestPoint(i, 20, 10), time.Time{})
	}
	m.add(spikeTestPoint(10, 50, 10), time.Time{})
	r := gin.New()
	r.GET("/spikes", h.GetPerformanceSpikes)
	for _, path := range []string{"/spikes", "/spikes?event=" + m.events[0].view.ID} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d", path, w.Code)
		}
		if strings.Contains(path, "event=") {
			var e performanceSpikeEvent
			if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || len(e.Samples) != 11 {
				t.Fatal("selected window missing", err)
			}
		}
	}
	for path, want := range map[string]int{"/spikes?since=invalid": 400, "/spikes?event=other-instance:1": 404} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Fatal(w.Code, want)
		}
	}
}

func TestPerformanceSpikeConcurrentSamplingAndSnapshots(t *testing.T) {
	m := &performanceSpikeMonitor{}
	var workers sync.WaitGroup
	for i := range 3 {
		workers.Add(1)
		go func(writer bool) {
			defer workers.Done()
			for j := range 500 {
				if writer {
					m.add(spikeTestPoint(j, 95, 20), time.Time{})
				} else {
					_ = m.snapshot(3, time.Time{}, "", j%20 == 0)
				}
			}
		}(i == 0)
	}
	workers.Wait()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.running.Store(true)
	go func() { m.run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("collector did not stop")
	}
	if m.running.Load() {
		t.Fatal("running flag survived cancellation")
	}
}

func TestPerformanceSpikeFixedMemoryBudget(t *testing.T) {
	size := unsafe.Sizeof(performanceSpikeMonitor{})
	t.Logf("fixed monitor storage = %d bytes; point = %d bytes", size, unsafe.Sizeof(performanceSpikePoint{}))
	if size > 1<<20 {
		t.Fatal("fixed history/event storage exceeded 1 MiB", size)
	}
}

func BenchmarkPerformanceSpikeCollect(b *testing.B) {
	m := &performanceSpikeMonitor{}
	m.collect()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		// Exercise the valid-interval path even when benchmarks run faster than
		// the production ticker. Host reads use the current OS implementation.
		m.previous.at = time.Now().Add(-time.Second)
		m.collect()
	}
}

func BenchmarkPerformanceSpikeRecord(b *testing.B) {
	m := &performanceSpikeMonitor{instanceID: "bench"}
	for i := range 10 {
		m.add(spikeTestPoint(i, 20, 10), time.Time{})
	}
	i := 10
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		m.add(spikeTestPoint(i, 95, 40), time.Time{})
		i++
	}
}

func BenchmarkPerformanceHostCPUParse(b *testing.B) {
	for _, cpus := range []int{8, 64, 512} {
		b.Run(fmt.Sprint(cpus), func(b *testing.B) {
			var input strings.Builder
			input.WriteString("cpu 1000 100 100 10000 100 50 10 10 90 10\n")
			for i := range cpus {
				fmt.Fprintf(&input, "cpu%d 100 10 10 1000 10 5 1 1 9 1\n", i)
			}
			input.WriteString("intr 0\n")
			source := strings.NewReader(input.String())
			var reader performanceHostReader
			reader.parse(source)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				source.Seek(0, io.SeekStart)
				reader.parse(source)
			}
		})
	}
}
