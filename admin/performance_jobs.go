package admin

import (
	"compress/gzip"
	"context"
	"errors"
	"log"
	"os"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const performanceJobTTL = 15 * time.Minute
const performanceJobTimeout = 5 * time.Minute

type performanceJobView struct {
	ID         string    `json:"id"`
	InstanceID string    `json:"instance_id"`
	RequestID  string    `json:"request_id"`
	State      string    `json:"state"`
	Stage      string    `json:"stage"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	ElapsedMS  int64     `json:"elapsed_ms"`
	StageMS    int64     `json:"stage_ms"`
	Bytes      int64     `json:"bytes"`
	Error      string    `json:"error,omitempty"`
	ErrorKind  string    `json:"error_kind,omitempty"`
	Kind       string    `json:"kind"`
}

type performanceJob struct {
	view           performanceJobView
	stageAt, ended time.Time
	cancel         context.CancelFunc
	timer          *time.Timer
	path           string
	downloading    bool
}

type performanceJobs struct {
	mu     sync.Mutex
	job    *performanceJob
	closed bool
	// Tests can inject a blocked/non-cancellable profiler or disk failure.
	generate func(context.Context, int, bool, performanceProgress) (*performanceBundle, error)
}

func (h *Handler) diagnosticJobs() *performanceJobs {
	h.performanceJobsOnce.Do(func() { h.performanceJobs = &performanceJobs{generate: h.generatePerformanceBundle} })
	return h.performanceJobs
}

func (j *performanceJob) snapshot() performanceJobView {
	v := j.view
	end := j.ended
	if end.IsZero() {
		end = time.Now()
	}
	v.ElapsedMS = end.Sub(v.CreatedAt).Milliseconds()
	v.StageMS = end.Sub(j.stageAt).Milliseconds()
	return v
}

func performanceJobActive(j *performanceJob) bool {
	return j.view.State == "running" || j.view.State == "stopping"
}

// One current task/artifact per instance: no growing job map or timer set.
func (m *performanceJobs) expireLocked(j *performanceJob) {
	if m.job != j || performanceJobActive(j) {
		return
	}
	if j.downloading {
		j.timer = time.AfterFunc(time.Minute, func() { m.mu.Lock(); defer m.mu.Unlock(); m.expireLocked(j) })
		return
	}
	if j.path != "" {
		if err := os.Remove(j.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			performanceLogStage(j.view.RequestID, j.view.ID, "cleanup", 0, err, true)
			j.timer = time.AfterFunc(time.Minute, func() { m.mu.Lock(); defer m.mu.Unlock(); m.expireLocked(j) })
			return
		}
		j.path = ""
	}
	j.view.State = "expired"
}

func (m *performanceJobs) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if j := m.job; j != nil {
		if performanceJobActive(j) {
			j.view.State = "stopping"
			j.cancel()
		} else {
			if j.timer != nil {
				j.timer.Stop()
			}
			m.expireLocked(j)
		}
	}
}

func (h *Handler) CreatePerformanceJob(c *gin.Context) {
	seconds, cpu, err := performanceCaptureOptions(c)
	if err != nil {
		writeError(c, 400, err.Error())
		return
	}
	kind := c.DefaultQuery("kind", "capture")
	if kind != "capture" && kind != "metrics" {
		writeError(c, 400, "kind 必须是 capture 或 metrics")
		return
	}
	id := c.Query("id")
	if _, err = uuid.Parse(id); err != nil {
		writeError(c, 400, "id 必须是 UUID")
		return
	}
	m := h.diagnosticJobs()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		writeError(c, 503, "实例正在停止")
		return
	}
	if m.job != nil && m.job.view.ID == id {
		v := m.job.snapshot()
		m.mu.Unlock()
		c.JSON(200, v)
		return
	}
	if m.job != nil && (performanceJobActive(m.job) || m.job.downloading) {
		v := m.job.snapshot()
		m.mu.Unlock()
		c.JSON(409, gin.H{"error": "已有诊断任务，请等待或取消", "job": v})
		return
	}
	if !performanceCaptureBusy.CompareAndSwap(false, true) {
		m.mu.Unlock()
		writeError(c, 409, "当前已有诊断采集")
		return
	}
	if m.job != nil {
		if m.job.timer != nil {
			m.job.timer.Stop()
		}
		m.expireLocked(m.job)
		if m.job.path != "" {
			performanceCaptureBusy.Store(false)
			m.mu.Unlock()
			writeError(c, 503, "旧诊断文件清理失败，请稍后重试")
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), performanceJobTimeout)
	now := time.Now().UTC()
	requestID := c.Writer.Header().Get("X-Request-ID")
	j := &performanceJob{view: performanceJobView{ID: id, InstanceID: h.performanceMonitor().instanceID, RequestID: requestID, State: "running", Stage: "queued", CreatedAt: now, Kind: kind}, stageAt: now, cancel: cancel}
	m.job = j
	v := j.snapshot()
	m.mu.Unlock()
	go h.runPerformanceJob(ctx, m, j, seconds, cpu)
	c.JSON(202, v)
}

func (h *Handler) runPerformanceJob(ctx context.Context, m *performanceJobs, j *performanceJob, seconds int, cpu bool) {
	// Context expiry requests cancellation only. The lease is held until every
	// profiler call has actually returned; a stuck profiler cannot be stacked.
	stopCancel := context.AfterFunc(ctx, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if performanceJobActive(j) {
			j.view.State = "stopping"
		}
	})
	defer func() { stopCancel(); j.cancel(); performanceCaptureBusy.Store(false) }()
	report := func(stage string, elapsed time.Duration, err error, done bool) {
		if !done {
			m.mu.Lock()
			j.view.Stage = stage
			j.stageAt = time.Now()
			m.mu.Unlock()
		}
		performanceLogStage(j.view.RequestID, j.view.ID, stage, elapsed, err, done)
	}
	var path string
	var size int64
	var err error
	func() {
		defer func() {
			if recover() != nil {
				err = errors.New("diagnostic capture panicked")
			}
		}()
		if j.view.Kind == "metrics" {
			path, size, err = h.generatePerformanceMetrics(ctx, report)
		} else {
			var b *performanceBundle
			b, err = m.generate(ctx, seconds, cpu, report)
			if b == nil && err == nil {
				err = errors.New("profiler returned no artifact")
			}
			if b != nil {
				if err == nil {
					err = ctx.Err()
				}
				if err == nil {
					err = b.file.Close()
					if err == nil {
						path, size = b.file.Name(), b.limited.written
						b.file = nil
					}
				}
				b.close()
			}
		}
	}()
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		err = ctx.Err()
	}
	j.ended = time.Now().UTC()
	j.view.ExpiresAt = j.ended.Add(performanceJobTTL)
	j.path, j.view.Bytes = path, size
	if err != nil {
		j.view.State = "failed"
		j.view.Error = performanceFailureCause(err)
		j.view.ErrorKind = "capture_failed"
		var pe *os.PathError
		switch {
		case errors.Is(err, context.Canceled):
			j.view.State = "canceled"
			j.view.ErrorKind = "canceled"
		case errors.Is(err, context.DeadlineExceeded):
			j.view.ErrorKind = "capture_timeout"
		case errors.As(err, &pe):
			j.view.ErrorKind = "temporary_file_failed"
		case errors.Is(err, errPerformanceCPUProfilerBusy):
			j.view.ErrorKind = "profiler_busy"
		}
		if j.path != "" {
			m.expireLocked(j)
			if j.path == "" {
				if errors.Is(err, context.Canceled) {
					j.view.State = "canceled"
				} else {
					j.view.State = "failed"
				}
			}
		}
	} else {
		j.view.State = "ready"
		j.view.Stage = "ready"
		j.stageAt = j.ended
	}
	log.Printf("[performance] request_id=%s job_id=%s phase=finished state=%s elapsed_ms=%d bytes=%d cause=%q", j.view.RequestID, j.view.ID, j.view.State, j.ended.Sub(j.view.CreatedAt).Milliseconds(), size, j.view.Error)
	if m.closed {
		m.expireLocked(j)
	} else {
		j.timer = time.AfterFunc(performanceJobTTL, func() { m.mu.Lock(); defer m.mu.Unlock(); m.expireLocked(j) })
	}
}

func (h *Handler) generatePerformanceMetrics(ctx context.Context, report performanceProgress) (path string, size int64, err error) {
	var f *os.File
	defer func() {
		if f != nil {
			f.Close()
			if path == "" {
				os.Remove(f.Name())
			}
		}
	}()
	err = performanceStage(ctx, report, "temporary_file", func() error { var e error; f, e = os.CreateTemp("", "codex2api-performance-*.json.gz"); return e })
	if err != nil {
		return
	}
	w := &performanceLimitedWriter{writer: f, limit: performanceBundleLimit}
	err = performanceStage(ctx, report, "pack", func() error {
		gz, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
		s := h.performanceMonitor().snapshot(performanceRetention)
		shortCPU := h.performanceMonitor().spikes.snapshot(performanceSpikeRetention, time.Time{}, "", true)
		s.ShortCPU = &shortCPU
		if len(s.Samples) > 0 {
			s.MemoryEvidence = memoryEvidenceFor(s.Samples[len(s.Samples)-1])
			s.CPUEvidence = cpuEvidenceFor(s.Samples[len(s.Samples)-1])
		}
		e := writePerformanceSnapshot(gz, s)
		closeErr := gz.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		if w.err != nil {
			return w.err
		}
		if w.overflow {
			return errors.New("metrics exceeded 32 MiB")
		}
		return f.Close()
	})
	if err == nil {
		path, size = f.Name(), w.written
	}
	return
}

func (h *Handler) GetPerformanceJob(c *gin.Context) {
	m := h.diagnosticJobs()
	m.mu.Lock()
	if m.job == nil || m.job.view.ID != c.Param("id") {
		m.mu.Unlock()
		writeError(c, 404, "诊断任务不存在或已过期；多实例部署请访问原实例")
		return
	}
	v := m.job.snapshot()
	m.mu.Unlock()
	c.JSON(200, v)
}

func (h *Handler) CancelPerformanceJob(c *gin.Context) {
	m := h.diagnosticJobs()
	m.mu.Lock()
	if m.job == nil || m.job.view.ID != c.Param("id") {
		m.mu.Unlock()
		writeError(c, 404, "诊断任务不存在")
		return
	}
	j := m.job
	if performanceJobActive(j) {
		j.view.State = "stopping"
		j.cancel()
	}
	v := j.snapshot()
	m.mu.Unlock()
	c.JSON(200, v)
}

func (h *Handler) DownloadPerformanceJob(c *gin.Context) {
	m := h.diagnosticJobs()
	m.mu.Lock()
	j := m.job
	if j == nil || j.view.ID != c.Param("id") {
		m.mu.Unlock()
		writeError(c, 404, "诊断任务不存在或已过期")
		return
	}
	if j.view.State != "ready" || j.downloading {
		m.mu.Unlock()
		writeError(c, 409, "文件尚未就绪或正在下载")
		return
	}
	if time.Now().After(j.view.ExpiresAt) {
		m.expireLocked(j)
		m.mu.Unlock()
		writeError(c, 410, "诊断文件已过期")
		return
	}
	f, err := os.Open(j.path)
	if err != nil {
		m.mu.Unlock()
		performanceLogStage(c.Writer.Header().Get("X-Request-ID"), j.view.ID, "send_open", 0, err, true)
		writeError(c, 503, performanceFailureCause(err))
		return
	}
	j.downloading = true
	size, kind := j.view.Bytes, j.view.Kind
	m.mu.Unlock()
	defer func() {
		f.Close()
		m.mu.Lock()
		defer m.mu.Unlock()
		j.downloading = false
		if m.closed || time.Now().After(j.view.ExpiresAt) {
			m.expireLocked(j)
		}
	}()
	ext, mime := ".zip", "application/zip"
	if kind == "metrics" {
		ext, mime = ".json.gz", "application/gzip"
	}
	if err = performanceSend(c, f, size, "performance-"+j.view.ID+ext, mime); err != nil && !c.Writer.Written() {
		writeError(c, 503, performanceFailureCause(err))
	}
}
