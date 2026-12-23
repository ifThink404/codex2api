package admin

import (
	"context"
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/internal/perfmon"
	"github.com/codex2api/proxy"
	"github.com/codex2api/proxy/wsrelay"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const performanceInterval = 5 * time.Second
const performanceRetention = 720

type performanceLogs struct {
	UsageMemory         database.QueueMemorySnapshot        `json:"usage_memory"`
	Mode                string                              `json:"mode"`
	UsagePending        int                                 `json:"usage_pending"`
	UsageCapacity       int                                 `json:"usage_capacity"`
	UsageQueueAvailable bool                                `json:"usage_queue_available"`
	ServiceErrors       database.ServiceErrorCollectorStats `json:"service_errors"`
	SessionErrors       database.ServiceErrorCollectorStats `json:"session_errors"`
	AuditPending        int                                 `json:"audit_pending"`
	AuditBytes          int64                               `json:"audit_bytes"`
	AuditDropped        uint64                              `json:"audit_dropped"`
}

type performanceCache struct {
	PrepareLimit       int    `json:"prepare_limit"`
	Preparing          int    `json:"preparing"`
	PrepareWaiting     int64  `json:"prepare_waiting"`
	MaxEntries         int    `json:"max_entries"`
	MaxEntryBytes      int64  `json:"max_entry_bytes"`
	HighWaterBytes     int64  `json:"high_water_bytes"`
	LargestEntryBytes  int64  `json:"largest_entry_bytes"`
	Expirations        uint64 `json:"expirations"`
	CountEvictions     uint64 `json:"count_evictions"`
	ByteEvictions      uint64 `json:"byte_evictions"`
	SharedWrites       uint64 `json:"shared_writes"`
	SharedUploaded     uint64 `json:"shared_uploaded_bytes"`
	SharedReused       uint64 `json:"shared_reused_bytes"`
	SharedRejections   uint64 `json:"shared_budget_rejections"`
	SharedErrors       uint64 `json:"shared_write_errors"`
	SharedAvailable    bool   `json:"shared_available"`
	Hits               uint64 `json:"hits"`
	Misses             uint64 `json:"misses"`
	Available          bool   `json:"available"`
	Entries            int    `json:"entries"`
	LogicalBytes       int64  `json:"logical_bytes"`
	SharedPayloadBytes int64  `json:"shared_payload_bytes"`
	LimitBytes         int64  `json:"limit_bytes"`
	Evictions          uint64 `json:"evictions"`
}

type accountListReadCounts struct {
	Full uint64 `json:"full"`
	Page uint64 `json:"page"`
	Lite uint64 `json:"lite"`
}

type performancePoint struct {
	Delivery              proxy.DeliveryMetrics         `json:"delivery"`
	AccountLists          accountListReadCounts         `json:"account_lists"`
	Redis                 *cache.RedisPersistenceSample `json:"redis,omitempty"`
	FullListWindowQueries uint64                        `json:"full_list_window_queries"`
	FullListWindowNanos   uint64                        `json:"full_list_window_nanos"`
	TierViews             proxy.SIWCTierViewStats       `json:"tier_views"`

	RetryReplay            perfmon.RetryReplayStats     `json:"retry_replay"`
	CPU                    performanceCPU               `json:"cpu_detail"`
	ResponseWork           [2]perfmon.ResponseWorkStats `json:"response_work"`
	Memory                 performanceMemory            `json:"memory"`
	SystemMemory           performanceSystemMemory      `json:"system_memory"`
	Bodies                 [5]perfmon.BodyStats         `json:"request_bodies"`
	MutexWaitPerSecond     float64                      `json:"mutex_wait_seconds_per_second"`
	DBOpen                 int                          `json:"db_open"`
	DBIdle                 int                          `json:"db_idle"`
	DBMaxOpen              int                          `json:"db_max_open"`
	SIWC                   proxy.SIWCPerformanceStats   `json:"siwc"`
	At                     time.Time                    `json:"at"`
	CPUAvailable           bool                         `json:"cpu_available"`
	CPUCores               float64                      `json:"cpu_cores"`
	CPUPercent             float64                      `json:"cpu_percent"` // 100% = one CPU core, like container charts
	CPUSeconds             float64                      `json:"cpu_seconds"`
	CPUCapacity            float64                      `json:"cpu_capacity"`
	GOMAXPROCS             int                          `json:"gomaxprocs"`
	RSSBytes               uint64                       `json:"rss_bytes"`
	RSSAvailable           bool                         `json:"rss_available"`
	ContainerBytes         uint64                       `json:"container_bytes"`
	ContainerLimitBytes    uint64                       `json:"container_limit_bytes"`
	ContainerAvailable     bool                         `json:"container_available"`
	ThrottleAvailable      bool                         `json:"throttle_available"`
	ThrottlePeriods        uint64                       `json:"throttle_periods"`
	CPUPeriods             uint64                       `json:"cpu_periods"`
	ThrottledPeriodPercent float64                      `json:"throttled_period_percent"`
	HeapBytes              uint64                       `json:"heap_bytes"`
	HeapLiveBytes          uint64                       `json:"heap_live_bytes"`
	HeapGoalBytes          uint64                       `json:"heap_goal_bytes"`
	HeapFreeBytes          uint64                       `json:"heap_free_bytes"`
	HeapReleasedBytes      uint64                       `json:"heap_released_bytes"`
	StackBytes             uint64                       `json:"stack_bytes"`
	GoMemoryBytes          uint64                       `json:"go_memory_bytes"`
	AllocBytesTotal        uint64                       `json:"alloc_bytes_total"`
	AllocBytesPerSecond    float64                      `json:"alloc_bytes_per_second"`
	GCCycles               uint64                       `json:"gc_cycles"`
	GCPerMinute            float64                      `json:"gc_per_minute"`
	GCCPUSeconds           float64                      `json:"gc_cpu_seconds"`
	GoBusyCPUSeconds       float64                      `json:"go_busy_cpu_seconds"`
	GCCPUPercent           float64                      `json:"gc_cpu_percent"` // estimate using only Go CPU-class counters
	GCPauseP99Ms           float64                      `json:"gc_pause_p99_ms"`
	Goroutines             uint64                       `json:"goroutines"`
	MutexWaitSeconds       float64                      `json:"mutex_wait_seconds"`
	ActiveRequests         int64                        `json:"active_requests"`
	RequestsTotal          int64                        `json:"requests_total"`
	RequestsPerSecond      float64                      `json:"requests_per_second"`
	DBInUse                int                          `json:"db_in_use"`
	DBWaitCount            int64                        `json:"db_wait_count"`
	DBWaitNanos            int64                        `json:"db_wait_nanos"`
	Cache                  performanceCache             `json:"cache"`
	Websocket              wsrelay.PerformanceStats     `json:"websocket"`
	Logs                   performanceLogs              `json:"logs"`
	Stages                 []perfmon.StageStats         `json:"stages"`
	CollectionMs           float64                      `json:"collection_ms"`
}

type performanceSnapshot struct {
	Build            map[string]string         `json:"build,omitempty"`
	CPUEvidence      []cpuEvidence             `json:"cpu_evidence,omitempty"`
	MemoryEvidence   []memoryEvidence          `json:"memory_evidence,omitempty"`
	SampleAgeSeconds float64                   `json:"sample_age_seconds"`
	Stale            bool                      `json:"stale"`
	CollectingStage  string                    `json:"collecting_stage,omitempty"`
	CollectingMs     float64                   `json:"collecting_ms,omitempty"`
	Version          int                       `json:"version"`
	InstanceID       string                    `json:"instance_id"`
	StartedAt        time.Time                 `json:"started_at"`
	GoVersion        string                    `json:"go_version"`
	OS               string                    `json:"os"`
	Arch             string                    `json:"arch"`
	Revision         string                    `json:"revision,omitempty"`
	Running          bool                      `json:"running"`
	IntervalSeconds  int                       `json:"interval_seconds"`
	RetentionSeconds int                       `json:"retention_seconds"`
	ShortCPU         *performanceSpikeSnapshot `json:"short_cpu,omitempty"`
	Samples          []performancePoint        `json:"samples"`
}

type performanceMonitor struct {
	spikes               performanceSpikeMonitor
	build                map[string]string
	cpuReader            performanceCPUReader
	memoryReader         performanceMemoryReader
	collectStarted       atomic.Int64
	collectStage         atomic.Int32
	startOnce            sync.Once
	running              atomic.Bool
	mu                   sync.RWMutex
	points               [performanceRetention]performancePoint
	next, count          int
	instanceID, revision string
	started              time.Time
	metricSamples        []metrics.Sample
	lastPauseCounts      []uint64
}

var performanceMetricNames = []string{
	"/memory/classes/heap/objects:bytes", "/gc/heap/live:bytes", "/gc/heap/goal:bytes",
	"/memory/classes/heap/free:bytes", "/memory/classes/heap/released:bytes", "/memory/classes/heap/stacks:bytes", "/memory/classes/total:bytes",
	"/gc/heap/allocs:bytes", "/gc/cycles/total:gc-cycles", "/cpu/classes/gc/total:cpu-seconds",
	"/cpu/classes/total:cpu-seconds", "/cpu/classes/idle:cpu-seconds", "/sched/goroutines:goroutines", "/sync/mutex/wait/total:seconds", "/sched/pauses/total/gc:seconds",
}

func (h *Handler) performanceMonitor() *performanceMonitor {
	h.performanceOnce.Do(func() {
		m := &performanceMonitor{instanceID: uuid.NewString(), started: h.startedAt}
		m.spikes.instanceID = m.instanceID
		if m.started.IsZero() {
			m.started = time.Now()
		}
		for _, name := range performanceMetricNames {
			m.metricSamples = append(m.metricSamples, metrics.Sample{Name: name})
		}
		if info, ok := debug.ReadBuildInfo(); ok {
			m.build = make(map[string]string)
			for _, setting := range info.Settings {
				switch setting.Key {
				case "vcs.revision", "vcs.modified", "CGO_ENABLED", "GOAMD64", "GOARM64", "GOEXPERIMENT", "-buildmode", "-compiler":
					m.build[setting.Key] = setting.Value
				}
				if setting.Key == "vcs.revision" {
					m.revision = setting.Value
				}
			}
		}
		h.performance = m
	})
	return h.performance
}

// Starts once at service startup, independent of page visits and usage-log mode.
// No SQL queries, forced GC, heap scans, full request bodies or growing labels.
func (h *Handler) StartPerformanceMonitor(ctx context.Context) {
	m := h.performanceMonitor()
	m.startOnce.Do(func() {
		m.running.Store(true)
		m.spikes.running.Store(true)
		go m.spikes.run(ctx)
		go func() {
			defer m.running.Store(false)
			defer h.diagnosticJobs().close()
			ticker := time.NewTicker(performanceInterval)
			defer ticker.Stop()
			for {
				if ctx.Err() != nil {
					return
				}
				m.collect(h)
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	})
}

func (m *performanceMonitor) collect(h *Handler) {
	started := time.Now()
	m.collectStarted.Store(started.UnixNano())
	m.collectStage.Store(1)
	defer func() { m.collectStage.Store(0); m.collectStarted.Store(0) }()
	metrics.Read(m.metricSamples)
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
	p := performancePoint{AccountLists: accountListReadCounts{Full: h.accountListFullReads.Load(), Page: h.accountListPageReads.Load(), Lite: h.accountListLiteReads.Load()}, Redis: h.redisPerformancePoint(), FullListWindowQueries: h.fullListUsageQueries.Load(), FullListWindowNanos: h.fullListUsageNanos.Load(), TierViews: proxy.SIWCTierViews(), At: started.UTC(), CPUCapacity: float64(runtime.NumCPU()), GOMAXPROCS: runtime.GOMAXPROCS(0),
		HeapBytes: uintAt(0), HeapLiveBytes: uintAt(1), HeapGoalBytes: uintAt(2), HeapFreeBytes: uintAt(3), HeapReleasedBytes: uintAt(4), StackBytes: uintAt(5), GoMemoryBytes: uintAt(6),
		AllocBytesTotal: uintAt(7), GCCycles: uintAt(8), GCCPUSeconds: floatAt(9), GoBusyCPUSeconds: math.Max(0, floatAt(10)-floatAt(11)), Goroutines: uintAt(12), MutexWaitSeconds: floatAt(13)}
	if v := m.metricSamples[14].Value; v.Kind() == metrics.KindFloat64Histogram {
		hist := v.Float64Histogram()
		p.GCPauseP99Ms = histogramIntervalP99(hist.Buckets, hist.Counts, m.lastPauseCounts) * 1000
		m.lastPauseCounts = append(m.lastPauseCounts[:0], hist.Counts...)
	}
	p.Memory = m.memoryReader.read()
	p.Bodies = perfmon.BodySnapshot()
	p.RetryReplay = perfmon.RetryReplaySnapshot()
	m.collectStage.Store(2)
	p.CPU = m.cpuReader.read()
	p.ResponseWork = perfmon.ResponseWorkSnapshot()
	p.SystemMemory = readPerformanceSystemMemory()
	p.CPUSeconds, p.CPUAvailable = p.CPU.Process.UserSeconds+p.CPU.Process.SystemSeconds, p.CPU.Process.Available
	if runtime.GOOS == "linux" {
		if f, err := os.Open("/proc/self/status"); err == nil {
			p.RSSBytes, p.RSSAvailable = parseLinuxProcessRSS(f)
			f.Close()
		}
		p.ContainerBytes, p.ContainerLimitBytes, p.ContainerAvailable = readContainerMemory()
		applyPerformanceCPUCapacity(&p)
	}
	m.collectStage.Store(3)
	if h.store != nil {
		p.ActiveRequests, p.RequestsTotal = h.store.RuntimeRequestCounts()
	}
	m.collectStage.Store(4)
	if h.db != nil {
		stats := h.db.Stats()
		p.DBOpen, p.DBIdle, p.DBMaxOpen = stats.OpenConnections, stats.Idle, stats.MaxOpenConnections
		p.DBInUse, p.DBWaitCount, p.DBWaitNanos = stats.InUse, stats.WaitCount, int64(stats.WaitDuration)
		p.Logs.Mode, p.Logs.UsagePending, p.Logs.UsageCapacity, p.Logs.UsageQueueAvailable = h.db.PerformanceUsageQueue()
		p.Logs.UsageMemory = h.db.PerformanceUsageMemory()
		p.Logs.ServiceErrors = h.db.ServiceErrorCollectorStats()
		p.Logs.SessionErrors = h.db.SessionErrorCollectorStats()
		audit := h.db.PromptFilterAuditStats()
		p.Logs.AuditPending = audit.PendingHigh + audit.PendingLow
		p.Logs.AuditBytes = audit.RetainedBytes
		p.Logs.AuditDropped = audit.DroppedHigh + audit.DroppedLow
	}
	m.collectStage.Store(5)
	if c, ok := proxy.TryGetResponseCacheOpsSnapshot(); ok {
		p.Cache = performanceCache{MaxEntries: c.EffectiveConfig.MaxEntries, MaxEntryBytes: c.EffectiveConfig.LocalMaxEntryBytes, HighWaterBytes: c.Stats.HighWaterBytes, LargestEntryBytes: c.Stats.LargestSeenEntryBytes, Expirations: c.Stats.Expirations, Hits: c.Stats.Hits, Misses: c.Stats.Misses, Available: true, Entries: c.Stats.Entries, LogicalBytes: c.Stats.Bytes, SharedPayloadBytes: c.Stats.SharedPayloadBytes, LimitBytes: c.EffectiveConfig.LocalMaxBytes, Evictions: c.Stats.ByteEvictions + c.Stats.CountEvictions}
		p.Cache.CountEvictions, p.Cache.ByteEvictions = c.Stats.CountEvictions, c.Stats.ByteEvictions
		if shared := c.Shared; shared != nil {
			p.Cache.SharedAvailable = true
			p.Cache.SharedWrites, p.Cache.SharedUploaded, p.Cache.SharedReused = shared.Writes, shared.UploadedBytes, shared.ReusedBytes
			p.Cache.SharedRejections, p.Cache.SharedErrors = shared.BudgetRejections, shared.WriteErrors
		}
		p.Cache.PrepareLimit, p.Cache.Preparing, p.Cache.PrepareWaiting = c.Stats.PrepareLimit, c.Stats.Preparing, c.Stats.PrepareWaiting
	}
	m.collectStage.Store(6)
	p.Websocket = wsrelay.PerformanceSnapshot()
	p.SIWC = proxy.SIWCPerformanceSnapshot()
	p.Delivery = proxy.DeliveryMetricsSnapshot()
	stages := perfmon.Snapshot()
	p.Stages = stages[:]
	p.CollectionMs = float64(time.Since(started)) / float64(time.Millisecond)
	m.add(p)
}

func deltaUint(current, previous uint64) uint64 {
	if current < previous {
		return 0
	}
	return current - previous
}
func derivePerformanceRates(p *performancePoint, before performancePoint) {
	seconds := p.At.Sub(before.At).Seconds()
	if seconds <= 0 {
		return
	}
	if p.CPUAvailable && before.CPUAvailable {
		p.CPUCores = math.Max(0, p.CPUSeconds-before.CPUSeconds) / seconds
		p.CPUPercent = p.CPUCores * 100
	}
	deriveMemoryRates(&p.Memory, before.Memory, seconds)
	deriveCPURates(&p.CPU, before.CPU, seconds)
	p.MutexWaitPerSecond = math.Max(0, p.MutexWaitSeconds-before.MutexWaitSeconds) / seconds
	p.AllocBytesPerSecond = float64(deltaUint(p.AllocBytesTotal, before.AllocBytesTotal)) / seconds
	p.GCPerMinute = float64(deltaUint(p.GCCycles, before.GCCycles)) / seconds * 60
	if busy := p.GoBusyCPUSeconds - before.GoBusyCPUSeconds; busy > 0 {
		p.GCCPUPercent = math.Min(100, math.Max(0, p.GCCPUSeconds-before.GCCPUSeconds)/busy*100)
	}
	if p.ThrottleAvailable && before.ThrottleAvailable && p.CPU.System.Scope == before.CPU.System.Scope && p.CPU.System.identity == before.CPU.System.identity {
		if periods := deltaUint(p.CPUPeriods, before.CPUPeriods); periods > 0 {
			p.ThrottledPeriodPercent = math.Min(100, float64(deltaUint(p.ThrottlePeriods, before.ThrottlePeriods))/float64(periods)*100)
		}
	}
	p.RequestsPerSecond = math.Max(0, float64(p.RequestsTotal-before.RequestsTotal)) / seconds
}

func (m *performanceMonitor) add(p performancePoint) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.count > 0 {
		derivePerformanceRates(&p, m.points[(m.next+performanceRetention-1)%performanceRetention])
	}
	m.points[m.next] = p
	m.next = (m.next + 1) % performanceRetention
	if m.count < performanceRetention {
		m.count++
	}
}

func (m *performanceMonitor) snapshot(limit int) performanceSnapshot {
	return m.snapshotSince(limit, time.Time{}, "")
}

func (m *performanceMonitor) snapshotSince(limit int, since time.Time, instance string) performanceSnapshot {
	if limit <= 0 || limit > performanceRetention {
		limit = performanceRetention
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := min(limit, m.count)
	if !since.IsZero() && instance == m.instanceID {
		// Polling allocates only new points, not a full hour of history per tab.
		for count > 0 && !m.points[(m.next-count+performanceRetention)%performanceRetention].At.After(since) {
			count--
		}
	}
	out := performanceSnapshot{Version: 2, InstanceID: m.instanceID, StartedAt: m.started.UTC(), GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH, Revision: m.revision, Running: m.running.Load(), IntervalSeconds: int(performanceInterval / time.Second), RetentionSeconds: performanceRetention * int(performanceInterval/time.Second), Samples: make([]performancePoint, count)}
	out.Build = m.build
	for i := range out.Samples {
		out.Samples[i] = m.points[(m.next-count+i+performanceRetention)%performanceRetention]
	}
	last := m.started
	if m.count > 0 {
		last = m.points[(m.next+performanceRetention-1)%performanceRetention].At
	}
	out.SampleAgeSeconds = math.Max(0, time.Since(last).Seconds())
	out.Stale = out.SampleAgeSeconds > 3*performanceInterval.Seconds()
	stages := [...]string{"", "runtime", "process", "accounts", "queues", "cache", "websocket"}
	if stage := m.collectStage.Load(); stage > 0 && int(stage) < len(stages) {
		out.CollectingStage = stages[stage]
		if started := m.collectStarted.Load(); started > 0 {
			out.CollectingMs = math.Max(0, float64(time.Since(time.Unix(0, started)))/float64(time.Millisecond))
		}
	}
	return out
}

func (h *Handler) GetPerformance(c *gin.Context) {
	limit := 120
	if raw := c.Query("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > performanceRetention {
			writeError(c, 400, "limit 必须在 1～720 之间")
			return
		}
		limit = n
	}
	c.Header("Cache-Control", "no-store")
	var since time.Time
	if raw := c.Query("since"); raw != "" {
		var err error
		since, err = time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			writeError(c, 400, "since 必须是 RFC3339 时间")
			return
		}
	}
	c.JSON(200, h.performanceMonitor().snapshotSince(limit, since, c.Query("instance")))
}

func histogramIntervalP99(buckets []float64, counts, previous []uint64) float64 {
	if len(previous) != len(counts) || len(buckets) != len(counts)+1 {
		return 0
	}
	var total uint64
	for i, n := range counts {
		total += deltaUint(n, previous[i])
	}
	if total == 0 {
		return 0
	}
	target := uint64(math.Ceil(float64(total) * 0.99))
	var seen uint64
	for i, n := range counts {
		seen += deltaUint(n, previous[i])
		if seen >= target {
			if math.IsInf(buckets[i+1], 0) {
				return math.Max(0, buckets[i])
			}
			return math.Max(0, buckets[i+1])
		}
	}
	return 0
}
