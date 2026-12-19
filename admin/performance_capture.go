package admin

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/pprof"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

const performanceProfileLimit = 8 << 20
const performanceBundleLimit = 32 << 20
const performanceMinimumHeadroom = 64 << 20

var performanceCaptureBusy atomic.Bool
var errPerformanceCPUProfilerBusy = errors.New("CPU profiler unavailable")

// Discard overflow/errors while satisfying the profiler's writer contract so
// StopCPUProfile always drains. An incomplete profile is never put in the ZIP.
// Unlike bytes.Buffer this writes to disk with a fixed 32 KiB copy buffer.
type performanceLimitedWriter struct {
	writer         io.Writer
	limit, written int64
	overflow       bool
	err            error
}

func (w *performanceLimitedWriter) Write(p []byte) (int, error) {
	n := len(p)
	if w.overflow || w.err != nil {
		return n, nil
	}
	if int64(n) > w.limit-w.written {
		w.overflow = true
		return n, nil
	}
	count, err := w.writer.Write(p)
	w.written += int64(count)
	if err == nil && count != n {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, nil
}

func performanceDownloadLease(c *gin.Context) bool {
	c.Header("Cache-Control", "no-store")
	if !performanceCaptureBusy.CompareAndSwap(false, true) {
		writeError(c, 409, "当前已有诊断采集或下载，请稍后重试")
		return false
	}
	return true
}

func (h *Handler) ExportPerformance(c *gin.Context) {
	if !performanceDownloadLease(c) {
		return
	}
	defer performanceCaptureBusy.Store(false)
	path, size, err := h.generatePerformanceMetrics(c.Request.Context(), performanceRequestProgress(c))
	if err != nil {
		writeError(c, 503, performanceFailureCause(err))
		return
	}
	defer os.Remove(path)
	file, err := os.Open(path)
	if err != nil {
		writeError(c, 503, performanceFailureCause(err))
		return
	}
	defer file.Close()
	performanceSend(c, file, size, fmt.Sprintf("performance-%s.json.gz", time.Now().UTC().Format("20060102T150405Z")), "application/gzip")
}

// Encode one ring point at a time, instead of allocating a multi-MiB temporary
// JSON encoding buffer for the whole hour. The copied snapshot is immutable.
func writePerformanceSnapshot(w io.Writer, s performanceSnapshot) error {
	points := s.Samples
	s.Samples = nil
	shortCPU := s.ShortCPU
	s.ShortCPU = nil
	metadata, err := json.Marshal(s)
	if err != nil {
		return err
	}
	// samples is always present and encoded last in performanceSnapshot.
	const tail = `"samples":null}`
	if len(metadata) < len(tail) || string(metadata[len(metadata)-len(tail):]) != tail {
		return errors.New("unexpected performance snapshot schema")
	}
	if _, err = w.Write(metadata[:len(metadata)-len(tail)]); err != nil {
		return err
	}
	if shortCPU != nil {
		if _, err = io.WriteString(w, `"short_cpu":`); err != nil {
			return err
		}
		if err = writePerformanceSpikeSnapshot(w, *shortCPU); err != nil {
			return err
		}
		if _, err = io.WriteString(w, ","); err != nil {
			return err
		}
	}
	if _, err = io.WriteString(w, `"samples":[`); err != nil {
		return err
	}
	encoder := json.NewEncoder(w)
	for i, p := range points {
		if i > 0 {
			if _, err = io.WriteString(w, ","); err != nil {
				return err
			}
		}
		if err = encoder.Encode(p); err != nil {
			return err
		}
	}
	_, err = io.WriteString(w, "]}")
	return err
}

// Live history is encoded point by point; each event is at most 72 points.
// Export does not ask encoding/json to buffer the whole high-frequency ring.
func writePerformanceSpikeSnapshot(w io.Writer, s performanceSpikeSnapshot) error {
	points, events := s.Samples, s.Events
	s.Samples, s.Events = nil, nil
	metadata, err := json.Marshal(s)
	if err != nil {
		return err
	}
	const tail = `"events":null,"samples":null}`
	if len(metadata) < len(tail) || string(metadata[len(metadata)-len(tail):]) != tail {
		return errors.New("unexpected spike snapshot schema")
	}
	if _, err = w.Write(metadata[:len(metadata)-len(tail)]); err != nil {
		return err
	}
	if _, err = io.WriteString(w, `"events":[`); err != nil {
		return err
	}
	encoder := json.NewEncoder(w)
	for i, event := range events {
		if i > 0 {
			if _, err = io.WriteString(w, ","); err != nil {
				return err
			}
		}
		if err = encoder.Encode(event); err != nil {
			return err
		}
	}
	if _, err = io.WriteString(w, `],"samples":[`); err != nil {
		return err
	}
	for i, point := range points {
		if i > 0 {
			if _, err = io.WriteString(w, ","); err != nil {
				return err
			}
		}
		if err = encoder.Encode(point); err != nil {
			return err
		}
	}
	_, err = io.WriteString(w, "]}")
	return err
}

func captureCPUProfile(ctx context.Context, duration time.Duration, writer io.Writer, start func(io.Writer) error, stop func()) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := start(writer); err != nil {
		return errors.Join(errPerformanceCPUProfilerBusy, err)
	}
	defer stop()
	return waitPerformanceWindow(ctx, duration)
}
func waitPerformanceWindow(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

type performanceProfileInfo struct {
	Name       string    `json:"name"`
	At         time.Time `json:"at"`
	DurationMS float64   `json:"duration_ms"`
	Bytes      int64     `json:"bytes"`
	Omitted    string    `json:"omitted,omitempty"`
}

type performanceBundle struct {
	report        performanceProgress
	file, scratch *os.File
	archive       *zip.Writer
	limited       *performanceLimitedWriter
	copyBuffer    []byte
	profiles      []performanceProfileInfo
	omissions     []string
}

func performanceProfileHeadroom(system performanceSystemMemory) string {
	if current, ok := system.Cgroup["current"]; ok {
		if limit := system.Cgroup["memory.max"]; limit > 0 && (current >= limit || limit-current < performanceMinimumHeadroom) {
			return "less than 64 MiB cgroup memory headroom; metrics retained"
		}
	}
	if available, ok := system.Host["MemAvailable"]; ok && available < performanceMinimumHeadroom {
		return "less than 64 MiB host memory available; metrics retained"
	}
	return ""
}

func (b *performanceBundle) omit(name, reason string) {
	b.profiles = append(b.profiles, performanceProfileInfo{Name: name, At: time.Now().UTC(), Omitted: reason})
	b.omissions = append(b.omissions, name+": "+reason)
}

func newPerformanceBundle() (*performanceBundle, error) {
	b := &performanceBundle{copyBuffer: make([]byte, 32<<10)}
	var err error
	b.file, err = os.CreateTemp("", "codex2api-performance-*.zip")
	if err != nil {
		return nil, err
	}
	b.scratch, err = os.CreateTemp("", "codex2api-profile-*")
	if err != nil {
		b.close()
		return nil, err
	}
	b.limited = &performanceLimitedWriter{writer: b.file, limit: performanceBundleLimit}
	b.archive = zip.NewWriter(b.limited)
	return b, nil
}
func (b *performanceBundle) close() {
	for _, f := range []*os.File{b.scratch, b.file} {
		if f != nil {
			name := f.Name()
			_ = f.Close()
			_ = os.Remove(name)
		}
	}
}
func (b *performanceBundle) entry(name string) (io.Writer, error) {
	return b.archive.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
}
func (b *performanceBundle) profile(ctx context.Context, name string, write func(io.Writer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.scratch.Truncate(0); err != nil {
		return err
	}
	if _, err := b.scratch.Seek(0, 0); err != nil {
		return err
	}
	w := &performanceLimitedWriter{writer: b.scratch, limit: performanceProfileLimit}
	info := performanceProfileInfo{Name: name, At: time.Now().UTC()}
	err := performanceStage(ctx, b.report, name, func() error {
		if err := write(w); err != nil {
			return err
		}
		return w.err
	})
	info.DurationMS = float64(time.Since(info.At)) / float64(time.Millisecond)
	info.Bytes = w.written
	if ctx.Err() != nil {
		return ctx.Err()
	}
	switch {
	case err != nil:
		info.Omitted = "capture failed"
	case w.err != nil:
		info.Omitted = "temporary file write failed"
		err = w.err
	case w.overflow:
		info.Omitted = "exceeded 8 MiB"
	case b.limited.written+w.written > performanceBundleLimit-(8<<20):
		info.Omitted = "bundle profile budget reached"
	}
	b.profiles = append(b.profiles, info)
	if info.Omitted != "" {
		b.omissions = append(b.omissions, name+": "+info.Omitted)
		return err
	}
	entry, err := b.entry(name)
	if err != nil {
		return err
	}
	if _, err = b.scratch.Seek(0, 0); err != nil {
		return err
	}
	// LimitReader avoids os.File.WriteTo bypassing the fixed copy buffer.
	err = performanceStage(ctx, b.report, "pack_profile", func() error {
		_, copyErr := io.CopyBuffer(entry, io.LimitReader(b.scratch, w.written), b.copyBuffer)
		return copyErr
	})
	return err
}
func (b *performanceBundle) runtimeProfile(ctx context.Context, name, kind string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if reason := performanceProfileHeadroom(readPerformanceSystemMemory()); reason != "" {
		b.omit(name, reason)
		return nil
	}
	if kind == "goroutine" && runtime.NumGoroutine() > 50000 {
		b.omit(name, "more than 50000 goroutines; metrics retained")
		return nil
	}
	return b.profile(ctx, name, func(w io.Writer) error { return pprof.Lookup(kind).WriteTo(w, 0) })
}

const performanceBundleNotes = `Codex2API memory and CPU diagnostic bundle (v2)
All data is local to instance_id in metrics.json. No forced GC, heap dump,
request bodies, environment variables, credentials or dynamic labels are collected.
Memory snapshots are sampled and can lag allocation by up to two GC cycles.
A 15s memory comparison captures before/after heap and goroutine profiles WITHOUT
CPU profiling; the CPU capture uses the same paired profiles plus cpu.pprof.
No new block/mutex profiling is enabled. mutex.pprof is present only if already enabled.

Retained memory: go tool pprof -top -inuse_space heap.pprof
Object count: go tool pprof -top -inuse_objects heap.pprof
Window allocations: go tool pprof -top -alloc_space -base heap-before.pprof heap.pprof
Window retained delta: go tool pprof -top -inuse_space -base heap-before.pprof heap.pprof
CPU hot spots: go tool pprof -top cpu.pprof
CPU callers: go tool pprof -top -cum cpu.pprof
Source lines: go tool pprof -list='package.Function' cpu.pprof
Stacks: go tool pprof -top goroutine.pprof
Use the matching binary/source and revision for line-by-line analysis.
The before/after heap profile timestamps in profiles include collection overhead;
window_start/end bracket the observation window, not exact GC boundaries.
No GC cycles during the window means live_comparable=false; do not infer a leak.

cpu_comparison aligns measured process user/kernel CPU, estimated Go CPU classes,
response processing counts/bytes/size buckets and stage work to this window.
Go CPU classes are estimates, not an exact partition of OS CPU. Cgroup cpu.stat
and PSI can include other processes; pressure_scope identifies host fallback.
Throttled seconds may exceed wall seconds; they are not a CPU utilization percent.
response_work counts projection passes (<=1KiB, <=64KiB, >64KiB), not unique events,
users, tokens or successful model calls. Both projections can see the same event.
Stage times include waits. Memory scheduler P99 and mutex waits are off-CPU clues.
CPU evidence suggests checks; only sampled stacks identify on-CPU functions.
Response work counters run only in CPU capture windows; enabled marks coverage.
Outside capture, cumulative values remain unchanged and are NOT live throughput.
Counters do not retain content and add no per-event timers or growing labels.

request_bodies are HTTP cached bodies retained until handler return. Capacity is
slice backing storage, not all parsed/copied objects; size and duration buckets
are non-cumulative histograms with upper bounds [64KiB,1MiB,4MiB,8MiB,16MiB,+Inf]
and [1s,5s,15s,30s,60s,120s,300s,+Inf]. Completed means handler returned, not model
success. Requests without a cached body and downstream WS frames are not counted.
SIWC read_ahead_bytes covers complete frames waiting to be consumed; it excludes
in-progress socket reads and consumer-owned frames. history_metadata_bytes covers
hash/evidence slice storage of sampled idle connections only, excluding strings.
These gauges overlap cache/readers and must NOT be added together as process RSS.
SIWC scans at most 4096 entries; partial counts are lower bounds, not full totals.

Go managed = total mapped minus released; it is not RSS. Free heap spans can be
returned; heap_unused is slack inside spans and is not necessarily releasable.
Cgroup anon/file/sock/slab, swap, PSI and oom counters help separate heap growth
from page cache, kernel/socket memory or other processes. Missing files are
listed as unavailable; memory.max/high may be absent when unlimited.
Memory evidence lists investigation directions, not automatic root-cause verdicts.

Profiles stream through one reusable temporary file (8MiB) into a temporary ZIP
(32MiB), using a 32KiB copy buffer. Legacy captures remove both files on return. Background jobs retain the finished
ZIP for 15 minutes, remove scratch files immediately and clean canceled/failed jobs.
A tmpfs temp directory still consumes container memory. Limits bound saved bytes,
not runtime-internal profiling memory or filesystem page cache. Oversized profiles
are omitted with a reason; truncated profiles are never exported. Full heap dumps,
smaps scans, forced GC and execution tracing are intentionally not enabled.
Known cgroup/host headroom below 64MiB skips new profiles while keeping metrics;
goroutine profiles are omitted above 50000 goroutines. Omissions include reasons.
The hour-long ring has 720 points; sampling continues without usage logs or tabs.
100% process CPU means one core. Stage wall time includes waits, not CPU time.
Profiles contain compiled function/source paths. No request identifiers are added.
`
