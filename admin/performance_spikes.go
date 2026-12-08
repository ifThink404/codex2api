package admin

import (
	"context"
	"math"
	"runtime/metrics"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/internal/perfmon"
	"github.com/gin-gonic/gin"
)

const (
	performanceSpikeRetention = 600
	performanceSpikeEvents    = 8
	performanceSpikePre       = 10
	performanceSpikeWindow    = 72 // 10 before + trigger + at most 60 seconds after
	performanceSpikeCooldown  = 30 * time.Second
)

type performanceSpikeStage struct {
	Name            string  `json:"name"`
	CallsPerSecond  float64 `json:"calls_per_second"`
	BytesPerSecond  float64 `json:"bytes_per_second"`
	WallMSPerSecond float64 `json:"wall_ms_per_second"` // elapsed work, not CPU time
	Active          int64   `json:"active"`
}

type performanceSpikePoint struct {
	At                    time.Time                                 `json:"at"`
	IntervalSeconds       float64                                   `json:"interval_seconds"`
	Gap                   bool                                      `json:"gap"`
	HostAvailable         bool                                      `json:"host_available"`
	HostCPUs              int                                       `json:"host_cpus"`
	HostBusyPercent       float64                                   `json:"host_busy_percent"`     // executing: excludes idle, iowait, steal
	HostNonIdlePercent    float64                                   `json:"host_non_idle_percent"` // includes iowait and steal
	HostUserPercent       float64                                   `json:"host_user_percent"`
	HostSystemPercent     float64                                   `json:"host_system_percent"`
	HostIOWaitPercent     float64                                   `json:"host_iowait_percent"`
	HostStealPercent      float64                                   `json:"host_steal_percent"`
	ProcessAvailable      bool                                      `json:"process_available"`
	ProcessShareAvailable bool                                      `json:"process_share_available"`
	ProcessCores          float64                                   `json:"process_cores"`
	ProcessUserCores      float64                                   `json:"process_user_cores"`
	ProcessSystemCores    float64                                   `json:"process_system_cores"`
	ProcessHostPercent    float64                                   `json:"process_host_percent"`
	GCCores               float64                                   `json:"gc_estimated_cores"`
	GCCycles              uint64                                    `json:"gc_cycles"`
	AllocBytesPerSecond   float64                                   `json:"alloc_bytes_per_second"`
	MutexWaitPerSecond    float64                                   `json:"mutex_wait_seconds_per_second"`
	Goroutines            uint64                                    `json:"goroutines"`
	RequestsPerSecond     float64                                   `json:"requests_per_second"`
	CompletedPerSecond    float64                                   `json:"completed_per_second"`
	CanceledPerSecond     float64                                   `json:"canceled_per_second"`
	ActiveRequests        int64                                     `json:"active_requests"`
	DiagnosticsActive     bool                                      `json:"diagnostics_active"`
	Stages                [perfmon.StageCount]performanceSpikeStage `json:"stages"`
	CollectionMS          float64                                   `json:"collection_ms"`
}

type performanceSpikeRaw struct {
	at                          time.Time
	host                        performanceHostTicks
	process                     performanceProcessTimes
	activity                    perfmon.ActivityStats
	stages                      [perfmon.StageCount]perfmon.StageStats
	alloc, gcCycles, goroutines uint64
	gcCPU, mutexWait            float64
}

// Baselines expose only computed averages; uncomputed point counters must not
// appear as zero-valued observations in exported diagnostics.
type performanceSpikeBaseline struct {
	From                  time.Time                                         `json:"from"`
	To                    time.Time                                         `json:"to"`
	HostCPUs              int                                               `json:"host_cpus"`
	HostNonIdlePercent    float64                                           `json:"host_non_idle_percent"`
	HostBusyPercent       float64                                           `json:"host_busy_percent"`
	HostIOWaitPercent     float64                                           `json:"host_iowait_percent"`
	HostStealPercent      float64                                           `json:"host_steal_percent"`
	ProcessShareAvailable bool                                              `json:"process_share_available"`
	ProcessHostPercent    float64                                           `json:"process_host_percent"`
	ProcessCores          float64                                           `json:"process_cores"`
	GCCores               float64                                           `json:"gc_estimated_cores"`
	RequestsPerSecond     float64                                           `json:"requests_per_second"`
	AllocBytesPerSecond   float64                                           `json:"alloc_bytes_per_second"`
	MutexWaitPerSecond    float64                                           `json:"mutex_wait_seconds_per_second"`
	Stages                [perfmon.StageCount]performanceSpikeBaselineStage `json:"stages"`
}

type performanceSpikeBaselineStage struct {
	Name            string  `json:"name"`
	CallsPerSecond  float64 `json:"calls_per_second"`
	BytesPerSecond  float64 `json:"bytes_per_second"`
	WallMSPerSecond float64 `json:"wall_ms_per_second"`
}

type performanceSpikeEvent struct {
	ID          string                   `json:"id"`
	TriggeredAt time.Time                `json:"triggered_at"`
	LastAt      time.Time                `json:"last_at"`
	Active      bool                     `json:"active"`
	Truncated   bool                     `json:"truncated"`
	Baseline    performanceSpikeBaseline `json:"baseline"`
	Peak        performanceSpikePoint    `json:"peak"`
	Signals     []string                 `json:"signals"`
	Samples     []performanceSpikePoint  `json:"samples,omitempty"`
}

type performanceSpikeRecord struct {
	view     performanceSpikeEvent
	points   [performanceSpikeWindow]performanceSpikePoint
	count    int
	lastHigh time.Time
}

type performanceSpikeSnapshot struct {
	Version               int                     `json:"version"`
	InstanceID            string                  `json:"instance_id"`
	Running               bool                    `json:"running"`
	SampleAgeSeconds      float64                 `json:"sample_age_seconds"`
	Stale                 bool                    `json:"stale"`
	IntervalSeconds       int                     `json:"interval_seconds"`
	RetentionSeconds      int                     `json:"retention_seconds"`
	EventCapacity         int                     `json:"event_capacity"`
	TriggerRisePercent    float64                 `json:"trigger_rise_percent"`
	TriggerMinimumPercent float64                 `json:"trigger_minimum_percent"`
	TriggerHighPercent    float64                 `json:"trigger_high_percent"`
	WarmupSamples         int                     `json:"warmup_samples"`
	CooldownSeconds       int                     `json:"cooldown_seconds"`
	Events                []performanceSpikeEvent `json:"events"`
	Samples               []performanceSpikePoint `json:"samples"` // last, for bounded streaming exports
}

// Independent of the five-second account/pool/cache sampler. Only one collector
// owns the reader/raw state. The fixed rings contain numbers and fixed labels.
type performanceSpikeMonitor struct {
	mu                    sync.RWMutex
	running               atomic.Bool
	instanceID            string
	hostReader            performanceHostReader
	metricSamples         [5]metrics.Sample
	previous              performanceSpikeRaw
	points                [performanceSpikeRetention]performanceSpikePoint
	next, count           int
	events                [performanceSpikeEvents]performanceSpikeRecord
	eventNext, eventCount int
	sequence              uint64
	cooldownUntil         time.Time
}

func (m *performanceSpikeMonitor) run(ctx context.Context) {
	defer m.running.Store(false)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		m.collect()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *performanceSpikeMonitor) collect() {
	started := time.Now()
	if m.metricSamples[0].Name == "" {
		for i, name := range [...]string{"/gc/heap/allocs:bytes", "/gc/cycles/total:gc-cycles", "/sched/goroutines:goroutines", "/cpu/classes/gc/total:cpu-seconds", "/sync/mutex/wait/total:seconds"} {
			m.metricSamples[i].Name = name
		}
	}
	metrics.Read(m.metricSamples[:])
	raw := performanceSpikeRaw{at: started, host: m.hostReader.read(), process: readPerformanceProcessTimes(), activity: perfmon.ActivitySnapshot(), stages: perfmon.Snapshot()}
	uintAt := func(i int) uint64 {
		v := m.metricSamples[i].Value
		if v.Kind() == metrics.KindUint64 {
			return v.Uint64()
		}
		return 0
	}
	floatAt := func(i int) float64 {
		v := m.metricSamples[i].Value
		if v.Kind() == metrics.KindFloat64 {
			return v.Float64()
		}
		return 0
	}
	raw.alloc, raw.gcCycles, raw.goroutines = uintAt(0), uintAt(1), uintAt(2)
	raw.gcCPU, raw.mutexWait = floatAt(3), floatAt(4)
	p := derivePerformanceSpike(raw, m.previous)
	p.DiagnosticsActive = performanceCaptureBusy.Load()
	m.previous = raw
	m.add(p, started)
}

func derivePerformanceSpike(now, before performanceSpikeRaw) performanceSpikePoint {
	p := performanceSpikePoint{At: now.at.UTC(), HostCPUs: now.host.CPUs, Goroutines: now.goroutines, ActiveRequests: now.activity.Active}
	for i, stage := range now.stages {
		p.Stages[i] = performanceSpikeStage{Name: stage.Name, Active: stage.Active}
	}
	dt := now.at.Sub(before.at).Seconds()
	p.IntervalSeconds = dt
	if before.at.IsZero() {
		p.IntervalSeconds = 0
	}
	// Delayed samples remain visible as gaps, never smoothed into a one-second
	// spike. A new contiguous baseline is required after a gap or counter reset.
	if before.at.IsZero() || dt < .25 || dt > 2.5 {
		p.Gap = true
		return p
	}
	if d, total, ok := performanceHostDelta(now.host, before.host); ok {
		p.HostAvailable = true
		p.HostUserPercent = (d[0] + d[1]) / total * 100
		p.HostSystemPercent = (d[2] + d[5] + d[6]) / total * 100
		p.HostBusyPercent = p.HostUserPercent + p.HostSystemPercent
		p.HostIOWaitPercent, p.HostStealPercent = d[4]/total*100, d[7]/total*100
		p.HostNonIdlePercent = math.Min(100, p.HostBusyPercent+p.HostIOWaitPercent+p.HostStealPercent)
	}
	if now.process.Available && before.process.Available && now.process.UserSeconds >= before.process.UserSeconds && now.process.SystemSeconds >= before.process.SystemSeconds {
		p.ProcessAvailable = true
		p.ProcessUserCores = (now.process.UserSeconds - before.process.UserSeconds) / dt
		p.ProcessSystemCores = (now.process.SystemSeconds - before.process.SystemSeconds) / dt
		p.ProcessCores = p.ProcessUserCores + p.ProcessSystemCores
		p.ProcessShareAvailable = p.HostAvailable && p.HostCPUs > 0
		if p.ProcessShareAvailable {
			p.ProcessHostPercent = p.ProcessCores / float64(p.HostCPUs) * 100
		}
	}
	p.GCCores = math.Max(0, now.gcCPU-before.gcCPU) / dt
	p.GCCycles = deltaUint(now.gcCycles, before.gcCycles)
	p.AllocBytesPerSecond = float64(deltaUint(now.alloc, before.alloc)) / dt
	p.MutexWaitPerSecond = math.Max(0, now.mutexWait-before.mutexWait) / dt
	p.RequestsPerSecond = float64(deltaUint(now.activity.Started, before.activity.Started)) / dt
	p.CompletedPerSecond = float64(deltaUint(now.activity.Completed, before.activity.Completed)) / dt
	p.CanceledPerSecond = float64(deltaUint(now.activity.Canceled, before.activity.Canceled)) / dt
	for i, stage := range now.stages {
		old := before.stages[i]
		if old.Name != stage.Name {
			continue
		}
		p.Stages[i].CallsPerSecond = float64(deltaUint(stage.Calls, old.Calls)) / dt
		p.Stages[i].BytesPerSecond = float64(deltaUint(stage.InputBytes, old.InputBytes)) / dt
		p.Stages[i].WallMSPerSecond = float64(deltaUint(stage.WallNanos, old.WallNanos)) / dt / 1e6
	}
	return p
}

// baseline is the preceding ten contiguous one-second intervals, not a
// cumulative average diluted by process uptime. Called with m.mu held.
func (m *performanceSpikeMonitor) baseline() (b performanceSpikeBaseline, ok bool) {
	if m.count < performanceSpikePre {
		return b, false
	}
	b.ProcessShareAvailable = true
	for i := 1; i <= performanceSpikePre; i++ {
		p := m.points[(m.next-i+performanceSpikeRetention)%performanceSpikeRetention]
		if p.Gap || !p.HostAvailable {
			return performanceSpikeBaseline{}, false
		}
		if b.HostCPUs != 0 && b.HostCPUs != p.HostCPUs {
			return performanceSpikeBaseline{}, false
		}
		b.From = p.At.Add(-time.Duration(p.IntervalSeconds * float64(time.Second)))
		if i == 1 {
			b.To = p.At
		}
		b.HostCPUs = p.HostCPUs
		b.HostNonIdlePercent += p.HostNonIdlePercent / performanceSpikePre
		b.HostBusyPercent += p.HostBusyPercent / performanceSpikePre
		b.HostIOWaitPercent += p.HostIOWaitPercent / performanceSpikePre
		b.HostStealPercent += p.HostStealPercent / performanceSpikePre
		b.ProcessHostPercent += p.ProcessHostPercent / performanceSpikePre
		b.ProcessCores += p.ProcessCores / performanceSpikePre
		b.ProcessShareAvailable = b.ProcessShareAvailable && p.ProcessShareAvailable
		b.GCCores += p.GCCores / performanceSpikePre
		b.RequestsPerSecond += p.RequestsPerSecond / performanceSpikePre
		b.AllocBytesPerSecond += p.AllocBytesPerSecond / performanceSpikePre
		b.MutexWaitPerSecond += p.MutexWaitPerSecond / performanceSpikePre
		for j, stage := range p.Stages {
			b.Stages[j].Name = stage.Name
			b.Stages[j].CallsPerSecond += stage.CallsPerSecond / performanceSpikePre
			b.Stages[j].BytesPerSecond += stage.BytesPerSecond / performanceSpikePre
			b.Stages[j].WallMSPerSecond += stage.WallMSPerSecond / performanceSpikePre
		}
	}
	return b, true
}

func performanceSpikeHigh(p performanceSpikePoint, baseline performanceSpikeBaseline) bool {
	return !p.Gap && p.HostAvailable && p.HostCPUs == baseline.HostCPUs && (p.HostNonIdlePercent >= 85 || p.HostNonIdlePercent >= 30 && p.HostNonIdlePercent >= baseline.HostNonIdlePercent+10)
}

func (m *performanceSpikeMonitor) add(p performanceSpikePoint, started time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var record *performanceSpikeRecord
	if m.eventCount > 0 {
		last := &m.events[(m.eventNext+performanceSpikeEvents-1)%performanceSpikeEvents]
		if last.view.Active {
			record = last
		}
	}
	if record == nil && !p.At.Before(m.cooldownUntil) {
		if baseline, ok := m.baseline(); ok && performanceSpikeHigh(p, baseline) {
			record = &m.events[m.eventNext]
			*record = performanceSpikeRecord{}
			m.sequence++
			record.view = performanceSpikeEvent{ID: m.instanceID + ":" + strconv.FormatUint(m.sequence, 10), TriggeredAt: p.At, Active: true, Baseline: baseline, Peak: p}
			for i := performanceSpikePre; i > 0; i-- {
				record.points[record.count] = m.points[(m.next-i+performanceSpikeRetention)%performanceSpikeRetention]
				record.count++
			}
			m.eventNext = (m.eventNext + 1) % performanceSpikeEvents
			m.eventCount = min(m.eventCount+1, performanceSpikeEvents)
		}
	}
	// Include fixed-ring bookkeeping in the displayed wall cost. The final few
	// assignments/unlock are excluded; benchmarks measure the entire collector.
	if !started.IsZero() {
		p.CollectionMS = float64(time.Since(started)) / float64(time.Millisecond)
	}
	if record != nil {
		if record.count < len(record.points) {
			record.points[record.count] = p
			record.count++
		}
		record.view.LastAt = p.At
		if p.HostAvailable && p.HostNonIdlePercent >= record.view.Peak.HostNonIdlePercent {
			record.view.Peak = p
		}
		if performanceSpikeHigh(p, record.view.Baseline) {
			record.lastHigh = p.At
		}
		capped := p.At.Sub(record.view.TriggeredAt) >= time.Minute || record.count == len(record.points)
		if capped || p.At.Sub(record.lastHigh) >= 10*time.Second {
			record.view.Active, record.view.Truncated = false, capped
			m.cooldownUntil = p.At.Add(performanceSpikeCooldown)
		}
	}
	m.points[m.next] = p
	m.next = (m.next + 1) % performanceSpikeRetention
	m.count = min(m.count+1, performanceSpikeRetention)
}

func performanceSpikeSignals(b performanceSpikeBaseline, p performanceSpikePoint) []string {
	out := make([]string, 0, 5)
	hostRise, processRise := p.HostNonIdlePercent-b.HostNonIdlePercent, p.ProcessHostPercent-b.ProcessHostPercent
	switch {
	case !b.ProcessShareAvailable || !p.ProcessShareAvailable || b.HostCPUs != p.HostCPUs:
		out = append(out, "unavailable")
	case hostRise >= 8 && processRise <= math.Max(2, hostRise*.2):
		out = append(out, "outside_process")
	case hostRise >= 8 && processRise >= math.Max(3, hostRise*.5):
		out = append(out, "process_correlated")
	default:
		out = append(out, "mixed")
	}
	if p.HostIOWaitPercent-b.HostIOWaitPercent >= 5 {
		out = append(out, "iowait")
	}
	if p.HostStealPercent-b.HostStealPercent >= 5 {
		out = append(out, "steal")
	}
	if p.GCCores-b.GCCores >= .1 {
		out = append(out, "gc")
	}
	if p.RequestsPerSecond >= b.RequestsPerSecond*1.5+2 {
		out = append(out, "requests")
	}
	if p.DiagnosticsActive {
		out = append(out, "diagnostics")
	}
	return out
}

func (m *performanceSpikeMonitor) snapshot(limit int, since time.Time, instance string, includeWindows bool) performanceSpikeSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit > performanceSpikeRetention {
		limit = performanceSpikeRetention
	}
	count := min(limit, m.count)
	if instance == m.instanceID && !since.IsZero() {
		for count > 0 && !m.points[(m.next-count+performanceSpikeRetention)%performanceSpikeRetention].At.After(since) {
			count--
		}
	}
	out := performanceSpikeSnapshot{Version: 1, InstanceID: m.instanceID, Running: m.running.Load(), IntervalSeconds: 1, RetentionSeconds: performanceSpikeRetention, EventCapacity: performanceSpikeEvents, TriggerRisePercent: 10, TriggerMinimumPercent: 30, TriggerHighPercent: 85, WarmupSamples: performanceSpikePre, CooldownSeconds: int(performanceSpikeCooldown / time.Second), Samples: make([]performanceSpikePoint, count), Events: make([]performanceSpikeEvent, 0, m.eventCount)}
	for i := range out.Samples {
		out.Samples[i] = m.points[(m.next-count+i+performanceSpikeRetention)%performanceSpikeRetention]
	}
	if m.count > 0 {
		out.SampleAgeSeconds = math.Max(0, time.Since(m.points[(m.next-1+performanceSpikeRetention)%performanceSpikeRetention].At).Seconds())
	}
	out.Stale = m.count == 0 || out.SampleAgeSeconds > 3
	for i := 1; i <= m.eventCount; i++ {
		r := &m.events[(m.eventNext-i+performanceSpikeEvents)%performanceSpikeEvents]
		view := r.view
		view.Signals = performanceSpikeSignals(view.Baseline, view.Peak)
		if includeWindows {
			view.Samples = append([]performanceSpikePoint(nil), r.points[:r.count]...)
		}
		out.Events = append(out.Events, view)
	}
	return out
}

func (h *Handler) GetPerformanceSpikes(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	m := &h.performanceMonitor().spikes
	if id := c.Query("event"); id != "" {
		// Copy just the selected bounded window, never all eight on live polling.
		m.mu.RLock()
		var view performanceSpikeEvent
		for i := 0; i < m.eventCount; i++ {
			r := &m.events[i]
			if r.view.ID == id {
				view = r.view
				view.Samples = append([]performanceSpikePoint(nil), r.points[:r.count]...)
				break
			}
		}
		m.mu.RUnlock()
		if view.ID == "" {
			writeError(c, 404, "波动记录已过期或属于其他实例")
			return
		}
		view.Signals = performanceSpikeSignals(view.Baseline, view.Peak)
		c.JSON(200, view)
		return
	}
	var since time.Time
	if raw := c.Query("since"); raw != "" {
		var err error
		since, err = time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			writeError(c, 400, "since 必须是 RFC3339 时间")
			return
		}
	}
	limit := 120
	if !since.IsZero() && c.Query("instance") == m.instanceID {
		limit = performanceSpikeRetention
	}
	c.JSON(200, m.snapshot(limit, since, c.Query("instance"), false))
}
