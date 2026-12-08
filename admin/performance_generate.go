package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"runtime/pprof"
	"strconv"
	"time"

	"github.com/codex2api/internal/perfmon"
	"github.com/gin-gonic/gin"
)

type performanceProgress func(stage string, elapsed time.Duration, err error, done bool)

func performanceStage(ctx context.Context, report performanceProgress, name string, run func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	start := time.Now()
	if report != nil {
		report(name, 0, nil, false)
	}
	err := run()
	if err == nil {
		err = ctx.Err()
	}
	if report != nil {
		report(name, time.Since(start), err, true)
	}
	return err
}

func performanceCaptureOptions(c *gin.Context) (seconds int, cpu bool, err error) {
	if raw := c.Query("seconds"); raw != "" {
		seconds, err = strconv.Atoi(raw)
		if err != nil || seconds != 0 && (seconds < 5 || seconds > 30) {
			return 0, false, errors.New("seconds 仅支持 0 或 5～30 秒")
		}
	}
	cpu = seconds > 0
	if raw := c.Query("cpu"); raw != "" {
		var value bool
		value, err = strconv.ParseBool(raw)
		if err != nil {
			return 0, false, errors.New("cpu 必须是 true 或 false")
		}
		cpu = value && seconds > 0
	}
	return seconds, cpu, nil
}

// Legacy endpoint remains compatible. The UI uses jobs; both share the same
// process-wide profiler lease and generation implementation.
func (h *Handler) CapturePerformance(c *gin.Context) {
	seconds, cpu, err := performanceCaptureOptions(c)
	if err != nil {
		writeError(c, 400, err.Error())
		return
	}
	if !performanceDownloadLease(c) {
		return
	}
	defer performanceCaptureBusy.Store(false)
	b, err := h.generatePerformanceBundle(c.Request.Context(), seconds, cpu, performanceRequestProgress(c))
	if err != nil {
		if c.Request.Context().Err() != nil {
			c.Status(499)
		} else if errors.Is(err, errPerformanceCPUProfilerBusy) {
			writeError(c, 409, "CPU profiler 正忙")
		} else {
			writeError(c, 503, performanceFailureCause(err))
		}
		return
	}
	defer b.close()
	performanceSend(c, b.file, b.limited.written, "performance-"+time.Now().UTC().Format("20060102T150405Z")+".zip", "application/zip")
}

func (h *Handler) generatePerformanceBundle(ctx context.Context, seconds int, cpu bool, report performanceProgress) (result *performanceBundle, err error) {
	var b *performanceBundle
	defer func() {
		if result == nil && b != nil {
			b.close()
		}
	}()
	if err = performanceStage(ctx, report, "temporary_file", func() error { var e error; b, e = newPerformanceBundle(); return e }); err != nil {
		return nil, err
	}
	b.report = report
	before := h.performanceMonitor().snapshot(1)
	if seconds > 0 {
		if err = b.runtimeProfile(ctx, "heap-before.pprof", "heap"); err != nil {
			return nil, err
		}
		if err = b.runtimeProfile(ctx, "goroutine-before.pprof", "goroutine"); err != nil {
			return nil, err
		}
	}
	var reader performanceMemoryReader
	var cpuReader performanceCPUReader
	stopResponseWork := func() {}
	if cpu {
		stopResponseWork = perfmon.StartResponseWorkCapture()
	}
	defer stopResponseWork()
	start := memoryBoundary(&reader, &cpuReader)
	if cpu {
		if reason := performanceProfileHeadroom(start.System); reason != "" {
			b.omit("cpu.pprof", reason)
			stopResponseWork()
			cpu = false
		}
	}
	if cpu {
		err = b.profile(ctx, "cpu.pprof", func(w io.Writer) error {
			return captureCPUProfile(ctx, time.Duration(seconds)*time.Second, w, pprof.StartCPUProfile, pprof.StopCPUProfile)
		})
	} else if seconds > 0 {
		err = performanceStage(ctx, report, "observation_window", func() error { return waitPerformanceWindow(ctx, time.Duration(seconds)*time.Second) })
	}
	if err != nil {
		return nil, err
	}
	end := memoryBoundary(&reader, &cpuReader)
	stopResponseWork()
	if err = b.runtimeProfile(ctx, "heap.pprof", "heap"); err != nil {
		return nil, err
	}
	if err = b.runtimeProfile(ctx, "goroutine.pprof", "goroutine"); err != nil {
		return nil, err
	}
	mutexFraction := runtime.SetMutexProfileFraction(-1)
	if mutexFraction > 0 {
		if err = b.runtimeProfile(ctx, "mutex.pprof", "mutex"); err != nil {
			return nil, err
		}
	}
	err = performanceStage(ctx, report, "pack", func() error {
		history := h.performanceMonitor().snapshot(performanceRetention)
		shortCPU := h.performanceMonitor().spikes.snapshot(performanceSpikeRetention, time.Time{}, "", true)
		history.ShortCPU = &shortCPU
		if len(history.Samples) > 0 {
			history.MemoryEvidence = memoryEvidenceFor(history.Samples[len(history.Samples)-1])
			history.CPUEvidence = cpuEvidenceFor(history.Samples[len(history.Samples)-1])
		}
		manifest := struct {
			Version               int                       `json:"version"`
			CapturedAt            time.Time                 `json:"captured_at"`
			WindowSeconds         int                       `json:"window_seconds"`
			CPUSeconds            int                       `json:"cpu_seconds"`
			MemProfileRate        int                       `json:"mem_profile_rate"`
			MutexProfileFraction  int                       `json:"mutex_profile_fraction"`
			TemporaryStorageLimit int                       `json:"temporary_storage_limit_bytes"`
			Profiles              []performanceProfileInfo  `json:"profiles"`
			Omissions             []string                  `json:"omissions"`
			Start                 performanceMemoryBoundary `json:"window_start"`
			End                   performanceMemoryBoundary `json:"window_end"`
			Comparison            memoryComparison          `json:"memory_comparison"`
			CPUComparison         cpuComparison             `json:"cpu_comparison"`
			Before                performanceSnapshot       `json:"before"`
		}{2, time.Now().UTC(), seconds, 0, runtime.MemProfileRate, mutexFraction, performanceBundleLimit + performanceProfileLimit, b.profiles, b.omissions, start, end, compareMemory(start, end), compareCPU(start, end), before}
		if cpu {
			manifest.CPUSeconds = seconds
		}
		entry, e := b.entry("metrics.json")
		if e != nil {
			return e
		}
		metadata, e := json.Marshal(manifest)
		if e != nil {
			return e
		}
		if _, e = entry.Write(metadata[:len(metadata)-1]); e != nil {
			return e
		}
		if _, e = io.WriteString(entry, `,"history":`); e != nil {
			return e
		}
		if e = writePerformanceSnapshot(entry, history); e != nil {
			return e
		}
		if _, e = io.WriteString(entry, "}"); e != nil {
			return e
		}
		entry, e = b.entry("README.txt")
		if e != nil {
			return e
		}
		if _, e = io.WriteString(entry, performanceBundleNotes); e != nil {
			return e
		}
		if e = b.archive.Close(); e != nil {
			return e
		}
		if b.limited.err != nil {
			return b.limited.err
		}
		if b.limited.overflow {
			return fmt.Errorf("diagnostic bundle exceeded %d bytes", performanceBundleLimit)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return b, nil
}
