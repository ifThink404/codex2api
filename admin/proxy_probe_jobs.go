package admin

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
)

const proxyProbeQueueLimit = 8192

type proxyProbeJob struct {
	target  auth.ProxyProbeTarget
	ctx     context.Context
	auto    bool
	done    chan struct{}
	element *list.Element
	result  proxyProbeResult
	err     error
}
type proxyProbeJobs struct {
	h              *Handler
	mu             sync.Mutex
	queue          list.List
	manualTail     *list.Element
	active         map[string]*proxyProbeJob
	workers, limit int
	refreshPending bool
	retired        map[string]struct{}
}

func (h *Handler) proxyTestJobs() *proxyProbeJobs {
	h.proxyProbeJobsOnce.Do(func() {
		n := database.DefaultProxyTestConcurrency
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if h.db != nil {
			if saved, err := h.db.ProxyTestConcurrency(ctx); err == nil {
				n = saved
			}
		}
		h.proxyProbeJobs = &proxyProbeJobs{h: h, limit: n, active: make(map[string]*proxyProbeJob), retired: make(map[string]struct{})}
		if h.store != nil {
			h.store.SetProxyProbeEnqueuer(func(target auth.ProxyProbeTarget) bool {
				_, err := h.proxyProbeJobs.enqueue(context.Background(), target, true)
				return err == nil
			}, h.proxyProbeJobs.setLimit)
		}
	})
	return h.proxyProbeJobs
}

func proxyProbeJobKey(t auth.ProxyProbeTarget) string { return fmt.Sprintf("%d:%s", t.ID, t.URL) }
func (q *proxyProbeJobs) enqueue(ctx context.Context, target auth.ProxyProbeTarget, automatic bool) (*proxyProbeJob, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	key := proxyProbeJobKey(target)
	if job := q.active[key]; job != nil {
		if !automatic && job.element != nil && target.Force {
			job.target.Force = true
		}
		if !automatic && job.element != nil && job.auto {
			q.prioritizeLocked(job)
		}
		return job, nil
	}
	if len(q.active) >= proxyProbeQueueLimit {
		return nil, errors.New("代理测试队列已满，请稍后重试")
	}
	job := &proxyProbeJob{ctx: ctx, target: target, auto: automatic, done: make(chan struct{})}
	q.active[key] = job
	job.element = q.queue.PushBack(job)
	if !automatic {
		q.prioritizeLocked(job)
	}
	q.startLocked()
	return job, nil
}
func (q *proxyProbeJobs) startLocked() {
	for q.workers < q.limit && q.workers < len(q.active) && q.queue.Len() > 0 {
		q.workers++
		if !q.h.db.RunBackgroundTask(q.worker) {
			q.workers--
			for element := q.queue.Front(); element != nil; element = element.Next() {
				job := element.Value.(*proxyProbeJob)
				job.err = errors.New("代理测试服务已停止")
				delete(q.active, proxyProbeJobKey(job.target))
				close(job.done)
			}
			q.queue.Init()
			q.manualTail = nil
			break
		}
	}
}
func (q *proxyProbeJobs) setLimit(n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.limit = min(database.MaxProxyTestConcurrency, max(1, n))
	q.startLocked()
}
func (q *proxyProbeJobs) concurrency() int { q.mu.Lock(); defer q.mu.Unlock(); return q.limit }

func (q *proxyProbeJobs) worker(ctx context.Context) {
	for {
		q.mu.Lock()
		if q.queue.Len() == 0 || q.workers > q.limit {
			q.workers--
			q.mu.Unlock()
			return
		}
		element := q.queue.Front()
		job := element.Value.(*proxyProbeJob)
		if q.manualTail == element {
			q.manualTail = nil
		}
		q.queue.Remove(element)
		job.element = nil
		q.mu.Unlock()
		q.run(ctx, job)
		q.mu.Lock()
		delete(q.active, proxyProbeJobKey(job.target))
		close(job.done)
		q.mu.Unlock()
	}
}

func (q *proxyProbeJobs) run(parent context.Context, job *proxyProbeJob) {
	ctx, cancel := context.WithTimeout(parent, 50*time.Second)
	defer cancel()
	stop := context.AfterFunc(job.ctx, cancel)
	defer stop()
	if job.ctx.Err() != nil {
		job.err = job.ctx.Err()
		q.finished(job)
		return
	}
	stamp := int64(0)
	if job.target.ID > 0 {
		var claimed bool
		stamp, claimed, job.err = q.h.db.ClaimProxyProbe(ctx, job.target.ID, job.target.URL, job.target.Force)
		if job.err != nil {
			q.finished(job)
			return
		}
		if !claimed {
			job.result = proxyProbeResult{Skipped: true, Error: "代理已测试、正在测试或配置已改变"}
			row, err := q.h.db.GetProxy(ctx, job.target.ID)
			if err == nil && row.URL == job.target.URL && row.ProbeState == "running" {
				// Another instance owns the lease. Retry only if it crashes;
				// a completed DB record will make the next claim a no-op.
				if q.h.store != nil {
					q.h.store.ProxyProbeFinished(job.target, job.result, errors.New("probe lease busy"))
				}
			} else {
				q.finished(job)
			}
			return
		}
	}
	job.result = q.h.runProxyProbe(ctx, strings.TrimSpace(job.target.URL), "en")
	job.result.Error = security.SanitizeLog(job.result.Error)
	job.result.CheckedAt = stamp
	job.result.State = "inconclusive"
	if job.result.Conclusive {
		job.result.State = "error"
		if job.result.Success {
			job.result.State = "success"
		}
	}
	if job.target.ID > 0 {
		saveCtx, saveCancel := context.WithTimeout(context.WithoutCancel(parent), 3*time.Second)
		defer saveCancel()
		job.err = q.h.db.CompleteProxyProbe(saveCtx, job.target.ID, job.target.URL, stamp, job.result)
		if job.err == nil && job.result.Conclusive && !job.result.Success {
			q.mu.Lock()
			q.retired[job.target.URL] = struct{}{}
			q.mu.Unlock()
		}
	}
	q.finished(job)
	if job.auto && job.target.ID > 0 && job.err == nil && !job.result.Skipped {
		q.scheduleRefresh()
	}
}
func (q *proxyProbeJobs) finished(job *proxyProbeJob) {
	if q.h.store != nil {
		q.h.store.ProxyProbeFinished(job.target, job.result, job.err)
	}
}

// Coalesce inventory publication and cross-instance notifications. A probe
// result updates its in-memory node immediately; never reload 5,000 rows once
// per tested proxy. Manual batches already publish once at their boundary.
func (q *proxyProbeJobs) scheduleRefresh() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.refreshPending {
		return
	}
	q.refreshPending = true
	if !q.h.db.RunBackgroundTask(func(ctx context.Context) {
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
		q.mu.Lock()
		q.refreshPending = false
		q.mu.Unlock()
		if ctx.Err() == nil {
			if err := q.h.reloadProxyPool(); err != nil {
				q.scheduleRefresh()
			}
			_ = q.h.db.InsertSchedulerOutboxEvent(ctx, database.SchedulerEntityProxy, 1, "proxy_probe_completed")
		}
	}) {
		q.refreshPending = false
	}
}

func (h *Handler) testProxyManaged(ctx context.Context, row *database.ProxyRow, force bool) (proxyProbeResult, error) {
	job, err := h.proxyTestJobs().enqueue(ctx, auth.ProxyProbeTarget{ID: row.ID, URL: row.URL, Pool: row.PoolType, Force: force}, false)
	if err != nil {
		return proxyProbeResult{}, err
	}
	select {
	case <-ctx.Done():
		return proxyProbeResult{}, ctx.Err()
	case <-job.done:
		return job.result, job.err
	}
}

func (h *Handler) UpdateProxyTestSettings(c *gin.Context) {
	var req struct {
		Concurrency int `json:"concurrency"`
	}
	if c.ShouldBindJSON(&req) != nil || req.Concurrency < 1 || req.Concurrency > database.MaxProxyTestConcurrency {
		writeError(c, http.StatusBadRequest, "代理测试并发必须为 1–64 的整数")
		return
	}
	if err := h.db.SetProxyTestConcurrency(c.Request.Context(), req.Concurrency); err != nil {
		writeInternalError(c, err)
		return
	}
	h.proxyTestJobs().setLimit(req.Concurrency)
	c.JSON(http.StatusOK, gin.H{"concurrency": req.Concurrency})
}

func (q *proxyProbeJobs) flushRetired() {
	q.mu.Lock()
	urls := make([]string, 0, len(q.retired))
	for url := range q.retired {
		urls = append(urls, url)
	}
	clear(q.retired)
	q.mu.Unlock()
	if len(urls) > 0 {
		q.h.removeProxyURLsFromRuntime(urls)
	}
}

// Interactive tests take priority over queued automatic work, within the same
// concurrency budget. List moves keep promotion O(1) even with 5,000 queued nodes.
func (q *proxyProbeJobs) prioritizeLocked(job *proxyProbeJob) {
	if q.manualTail == job.element {
		return
	}
	if q.manualTail == nil {
		q.queue.MoveToFront(job.element)
	} else {
		q.queue.MoveAfter(job.element, q.manualTail)
	}
	q.manualTail = job.element
}
