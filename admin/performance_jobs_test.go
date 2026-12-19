package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func createPerformanceTestJob(t *testing.T, h *Handler, r *gin.Engine, id, kind string) performanceJobView {
	t.Helper()
	w := performanceTestRequest(r, "POST", "/api/admin/ops/performance/jobs?id="+id+"&kind="+kind, h.adminSecretEnv)
	if w.Code != 202 && w.Code != 200 {
		t.Fatalf("create %d: %s", w.Code, w.Body)
	}
	var v performanceJobView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func waitPerformanceJob(t *testing.T, m *performanceJobs) performanceJobView {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		v := m.job.snapshot()
		m.mu.Unlock()
		if v.State != "running" && v.State != "stopping" && !performanceCaptureBusy.Load() {
			return v
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("job did not finish")
	return performanceJobView{}
}

func TestPerformanceJobCancellationKeepsProfilerLeaseAndPollingResponsive(t *testing.T) {
	h, r := performanceTestRouter()
	m := h.diagnosticJobs()
	defer m.close()
	entered, release := make(chan struct{}), make(chan struct{})
	var captures atomic.Int32
	m.generate = func(ctx context.Context, _ int, _ bool, report performanceProgress) (*performanceBundle, error) {
		captures.Add(1)
		err := performanceStage(ctx, report, "heap.pprof", func() error { close(entered); <-release; return nil })
		return nil, err
	}
	id := uuid.NewString()
	createPerformanceTestJob(t, h, r, id, "capture")
	<-entered
	createPerformanceTestJob(t, h, r, id, "capture") // Lost response/repeated click is idempotent.
	for i := 0; i < 10; i++ {
		start := time.Now()
		w := performanceTestRequest(r, "GET", "/api/admin/ops/performance", h.adminSecretEnv)
		if w.Code != 200 || time.Since(start) > time.Second {
			t.Fatal("profiler blocked polling")
		}
	}
	w := performanceTestRequest(r, "DELETE", "/api/admin/ops/performance/jobs/"+id, h.adminSecretEnv)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"stopping"`) || !performanceCaptureBusy.Load() {
		t.Fatalf("premature cancel: %s", w.Body)
	}
	w = performanceTestRequest(r, "POST", "/api/admin/ops/performance/jobs?id="+uuid.NewString(), h.adminSecretEnv)
	if w.Code != 409 || captures.Load() != 1 {
		t.Fatal("stacked profiler after cancellation")
	}
	close(release)
	v := waitPerformanceJob(t, m)
	if v.State != "canceled" || v.Stage != "heap.pprof" || v.ErrorKind != "canceled" {
		t.Fatalf("wrong cancellation evidence: %+v", v)
	}
}

func TestPerformanceJobDetachedFromCreateAndRetryableDownloads(t *testing.T) {
	h, r := performanceTestRouter()
	m := h.diagnosticJobs()
	defer m.close()
	id := uuid.NewString()
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("POST", "/api/admin/ops/performance/jobs?id="+id+"&kind=metrics", nil).WithContext(ctx)
	req.Header.Set("X-Admin-Key", h.adminSecretEnv)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	cancel()
	if w.Code != 202 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	if v := waitPerformanceJob(t, m); v.State != "ready" || v.Bytes == 0 {
		t.Fatalf("create disconnect canceled job: %+v", v)
	}
	path := "/api/admin/ops/performance/jobs/" + id + "/download"
	broken := &performanceBrokenWriter{ResponseRecorder: httptest.NewRecorder()}
	req = httptest.NewRequest("GET", path, nil)
	req.Header.Set("X-Admin-Key", h.adminSecretEnv)
	r.ServeHTTP(broken, req)
	if !broken.attempted {
		t.Fatal("no failed send attempted")
	}
	a := performanceTestRequest(r, "GET", path, h.adminSecretEnv)
	b := performanceTestRequest(r, "GET", path, h.adminSecretEnv)
	if a.Code != 200 || !bytes.Equal(a.Body.Bytes(), b.Body.Bytes()) {
		t.Fatal("download failure did not retain artifact")
	}
	for _, endpoint := range []struct{ method, path string }{{"GET", path}, {"GET", "/api/admin/ops/performance/jobs/" + id}, {"DELETE", "/api/admin/ops/performance/jobs/" + id}, {"POST", "/api/admin/ops/performance/jobs?id=" + uuid.NewString()}} {
		if w := performanceTestRequest(r, endpoint.method, endpoint.path, "ordinary-key"); w.Code != 401 {
			t.Fatal("job auth bypass")
		}
	}
	m.mu.Lock()
	file := m.job.path
	m.job.timer.Stop()
	m.job.view.ExpiresAt = time.Now().Add(-time.Second)
	m.mu.Unlock()
	if w := performanceTestRequest(r, "GET", path, h.adminSecretEnv); w.Code != 410 {
		t.Fatal("expired file downloaded")
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired artifact retained")
	}
}

type performanceBrokenWriter struct {
	*httptest.ResponseRecorder
	attempted bool
}

func (w *performanceBrokenWriter) Write(p []byte) (int, error) {
	w.attempted = true
	return 0, errors.New("simulated broken pipe")
}

type performanceSlowWriter struct {
	*httptest.ResponseRecorder
	entered, release chan struct{}
}

func (w *performanceSlowWriter) Write(p []byte) (int, error) {
	select {
	case <-w.entered:
	default:
		close(w.entered)
	}
	<-w.release
	return w.ResponseRecorder.Write(p)
}

func TestPerformanceSlowDownloadDoesNotBlockPollingOrDuplicateMemory(t *testing.T) {
	h, r := performanceTestRouter()
	m := h.diagnosticJobs()
	defer m.close()
	id := uuid.NewString()
	createPerformanceTestJob(t, h, r, id, "metrics")
	waitPerformanceJob(t, m)
	w := &performanceSlowWriter{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	req := httptest.NewRequest("GET", "/api/admin/ops/performance/jobs/"+id+"/download", nil)
	req.Header.Set("X-Admin-Key", h.adminSecretEnv)
	done := make(chan struct{})
	go func() { defer close(done); r.ServeHTTP(w, req) }()
	<-w.entered
	poll := performanceTestRequest(r, "GET", "/api/admin/ops/performance", h.adminSecretEnv)
	if poll.Code != 200 {
		t.Fatal("poll blocked by send")
	}
	if duplicate := performanceTestRequest(r, "GET", req.URL.String(), h.adminSecretEnv); duplicate.Code != 409 {
		t.Fatal("duplicate send allowed")
	}
	m.mu.Lock()
	file := m.job.path
	m.job.timer.Stop()
	m.expireLocked(m.job)
	m.mu.Unlock()
	if _, err := os.Stat(file); err != nil {
		t.Fatal("artifact deleted during send")
	}
	close(w.release)
	<-done
}

func TestPerformanceJobDiskFailurePreservesCauseAndCleansLease(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(bad, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(key, bad)
	}
	h, r := performanceTestRouter()
	m := h.diagnosticJobs()
	defer m.close()
	createPerformanceTestJob(t, h, r, uuid.NewString(), "capture")
	v := waitPerformanceJob(t, m)
	if v.State != "failed" || v.Stage != "temporary_file" || v.ErrorKind != "temporary_file_failed" || strings.Contains(v.Error, dir) {
		t.Fatalf("disk cause lost/leaked: %+v", v)
	}
}

func TestPerformanceJobCreationSurvivesProxyHeaderDeadline(t *testing.T) {
	h, r := performanceTestRouter()
	m := h.diagnosticJobs()
	defer m.close()
	release := make(chan struct{})
	m.generate = func(ctx context.Context, _ int, _ bool, report performanceProgress) (*performanceBundle, error) {
		err := performanceStage(ctx, report, "heap.pprof", func() error { <-release; return nil })
		return nil, err
	}
	origin := httptest.NewServer(r)
	defer origin.Close()
	u, _ := url.Parse(origin.URL)
	proxy := httputil.NewSingleHostReverseProxy(u)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 100 * time.Millisecond
	defer transport.CloseIdleConnections()
	proxy.Transport = transport
	front := httptest.NewServer(proxy)
	defer front.Close()
	id := uuid.NewString()
	req, _ := http.NewRequest("POST", front.URL+"/api/admin/ops/performance/jobs?id="+id, nil)
	req.Header.Set("X-Admin-Key", h.adminSecretEnv)
	resp, err := front.Client().Do(req)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 202 {
		close(release)
		t.Fatalf("proxy start status %d", resp.StatusCode)
	}
	performanceTestRequest(r, "DELETE", "/api/admin/ops/performance/jobs/"+id, h.adminSecretEnv)
	close(release)
	waitPerformanceJob(t, m)
}

func TestPerformanceCaptureCancelDuringTemporaryFileCreationCleansFiles(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(key, dir)
	}
	h := &Handler{}
	for _, metrics := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		report := func(stage string, _ time.Duration, _ error, done bool) {
			if stage == "temporary_file" && !done {
				cancel()
			}
		}
		var err error
		if metrics {
			_, _, err = h.generatePerformanceMetrics(ctx, report)
		} else {
			_, err = h.generatePerformanceBundle(ctx, 0, false, report)
		}
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel lost: %v", err)
		}
		files, e := os.ReadDir(dir)
		if e != nil || len(files) != 0 {
			t.Fatalf("canceled create leaked files: %v %v", files, e)
		}
	}
}

func TestPerformanceProfileWriteFailureIsNotSilentlyOmitted(t *testing.T) {
	b, err := newPerformanceBundle()
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	err = b.profile(context.Background(), "heap.pprof", func(w io.Writer) error {
		b.scratch.Close()
		_, e := w.Write([]byte("profile"))
		return e
	})
	if err == nil {
		t.Fatal("disk failure silently returned success")
	}
}

func TestPerformanceRequestLogsSkipFastPollingAndCorrelateAuth(t *testing.T) {
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(previous)
	h, r := performanceTestRouter()
	if w := performanceTestRequest(r, "GET", "/api/admin/ops/performance", h.adminSecretEnv); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if strings.Contains(output.String(), "[performance]") {
		t.Fatalf("normal polling emitted detail logs: %s", &output)
	}
	id := uuid.NewString()
	req := httptest.NewRequest("POST", "/api/admin/ops/performance/jobs?id="+uuid.NewString(), nil)
	req.Header.Set("X-Performance-Request-ID", id)
	req.Header.Set("X-Admin-Key", "private-invalid-test-key")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != 401 || w.Header().Get("X-Request-ID") != id || !strings.Contains(output.String(), "phase=auth") || !strings.Contains(output.String(), id) {
		t.Fatalf("auth evidence missing: %s", &output)
	}
	if strings.Contains(output.String(), "private-invalid-test-key") {
		t.Fatal("key leaked in logs")
	}
}

func TestPerformanceJobAuthChangesApplyImmediately(t *testing.T) {
	db := newTestAdminDB(t)
	settings := defaultBootstrapSettings()
	settings.AdminSecret = "old-diagnostic-admin-key"
	if err := db.UpdateSystemSettings(context.Background(), settings); err != nil {
		t.Fatal(err)
	}
	h := &Handler{db: db}
	r := gin.New()
	h.RegisterRoutes(r)
	m := h.diagnosticJobs()
	defer m.close()
	id := uuid.NewString()
	w := performanceTestRequest(r, "POST", "/api/admin/ops/performance/jobs?id="+id+"&kind=metrics", settings.AdminSecret)
	if w.Code != 202 {
		t.Fatalf("create %d %s", w.Code, w.Body)
	}
	waitPerformanceJob(t, m)
	settings.AdminSecret = "new-diagnostic-admin-key"
	if err := db.UpdateSystemSettings(context.Background(), settings); err != nil {
		t.Fatal(err)
	}
	path := "/api/admin/ops/performance/jobs/" + id + "/download"
	if w := performanceTestRequest(r, "GET", path, "old-diagnostic-admin-key"); w.Code != 401 {
		t.Fatal("revoked key can still download")
	}
	if w := performanceTestRequest(r, "GET", path, settings.AdminSecret); w.Code != 200 {
		t.Fatalf("new key rejected: %d", w.Code)
	}
}
