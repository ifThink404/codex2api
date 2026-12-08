package admin

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type performanceRequestTrace struct {
	id, operation string
	started       time.Time
	auth          time.Duration
	authCause     string
}

const performanceTraceKey = "performance_request_trace"

func performanceTrace(c *gin.Context) *performanceRequestTrace {
	v, _ := c.Get(performanceTraceKey)
	t, _ := v.(*performanceRequestTrace)
	return t
}

// Attached before auth; normal 5s polls/status reads produce no detailed logs.
func performanceRequestMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.Request.URL.Path
		if !strings.HasPrefix(path, "/api/admin/ops/performance") {
			c.Next()
			return
		}
		id := c.GetHeader("X-Performance-Request-ID")
		if _, err := uuid.Parse(id); err != nil {
			id = uuid.NewString()
		}
		op := "poll"
		switch {
		case strings.HasSuffix(path, "/download") || strings.HasSuffix(path, "/export"):
			op = "download"
		case c.Request.Method == "POST":
			op = "capture"
		case c.Request.Method == "DELETE":
			op = "cancel"
		case strings.Contains(path, "/jobs/"):
			op = "status"
		}
		trace := &performanceRequestTrace{id: id, operation: op, started: time.Now()}
		c.Set(performanceTraceKey, trace)
		c.Header("X-Request-ID", id)
		c.Header("Cache-Control", "no-store")
		defer func() {
			d := time.Since(trace.started)
			if op != "poll" && op != "status" || d >= time.Second || c.Writer.Status() >= 400 || c.Request.Context().Err() != nil {
				log.Printf("[performance] request_id=%s operation=%s phase=request_end elapsed_ms=%.3f auth_ms=%.3f status=%d bytes=%d cause=%q", id, op, float64(d)/float64(time.Millisecond), float64(trace.auth)/float64(time.Millisecond), c.Writer.Status(), c.Writer.Size(), performanceFailureCause(c.Request.Context().Err()))
			}
		}()
		c.Next()
	}
}

func performanceAuthStart(c *gin.Context) func() {
	trace := performanceTrace(c)
	if trace == nil {
		return func() {}
	}
	start := time.Now()
	done := false
	return func() {
		if done {
			return
		}
		done = true
		trace.auth = time.Since(start)
		if trace.operation != "poll" && trace.operation != "status" || trace.auth >= time.Second || c.IsAborted() {
			log.Printf("[performance] request_id=%s operation=%s phase=auth elapsed_ms=%.3f status=%d cause=%q", trace.id, trace.operation, float64(trace.auth)/float64(time.Millisecond), c.Writer.Status(), trace.authCause)
		}
	}
}

func performanceFailureCause(err error) string {
	if err == nil {
		return ""
	}
	// Keep the OS cause (ENOSPC, EACCES...), without leaking local paths.
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Op + ": " + pathErr.Err.Error()
	}
	value := security.MaskSensitiveData(err.Error())
	if len(value) > 512 {
		value = value[:512]
	}
	return value
}

func performanceLogStage(requestID, jobID, stage string, elapsed time.Duration, err error, done bool) {
	log.Printf("[performance] request_id=%s job_id=%s phase=%s done=%t elapsed_ms=%.3f cause=%q", requestID, jobID, stage, done, float64(elapsed)/float64(time.Millisecond), performanceFailureCause(err))
}

func performanceRequestProgress(c *gin.Context) performanceProgress {
	trace := performanceTrace(c)
	id := ""
	if trace != nil {
		id = trace.id
	}
	return func(stage string, elapsed time.Duration, err error, done bool) {
		performanceLogStage(id, c.Param("id"), stage, elapsed, err, done)
	}
}

func performanceSend(c *gin.Context, file *os.File, size int64, name, contentType string) error {
	return performanceStage(c.Request.Context(), performanceRequestProgress(c), "send", func() error {
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return err
		}
		c.Header("Content-Disposition", `attachment; filename="`+name+`"`)
		c.Header("Content-Type", contentType)
		c.Header("Content-Length", strconv.FormatInt(size, 10))
		control := http.NewResponseController(c.Writer)
		defer control.SetWriteDeadline(time.Time{})
		written, err := io.CopyBuffer(performanceIdleWriter{c.Writer, control}, &performanceContextReader{c.Request.Context(), io.LimitReader(file, size)}, make([]byte, 32<<10))
		if err == nil && written != size {
			err = io.ErrUnexpectedEOF
		}
		return err
	})
}

type performanceIdleWriter struct {
	io.Writer
	control *http.ResponseController
}

func (w performanceIdleWriter) Write(p []byte) (int, error) {
	// Bound a stalled client without imposing a total duration on a progressing
	// slow download. Recorder/custom writers may not implement deadlines.
	if err := w.control.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return 0, err
	}
	return w.Writer.Write(p)
}

type performanceContextReader struct {
	ctx context.Context
	io.Reader
}

func (r *performanceContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}
