package admin

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func (h *Handler) SetRedisPersistence(p *cache.RedisPersistence) { h.redisPersistence = p }

func redisSelected(runtime, selected map[string]string) (map[string]string, bool) {
	result := make(map[string]string, len(selected))
	for key := range selected {
		v, ok := runtime[key]
		if !ok {
			return nil, false
		}
		result[key] = v
	}
	return result, true
}

// Dropping an override restores the value observed before taking ownership.
func redisDraftTarget(s database.RedisPersistenceRecord) map[string]string {
	target := make(map[string]string, len(s.Owned)+len(s.Draft))
	for k := range s.Owned {
		target[k] = s.Original[k]
	}
	maps.Copy(target, s.Draft)
	return target
}

func redisMatches(runtime, selected map[string]string) bool {
	actual, ok := redisSelected(runtime, selected)
	return ok && maps.Equal(actual, selected)
}

func redisManagementError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "noperm"), strings.Contains(msg, "noauth"), strings.Contains(msg, "wrongpass"), strings.Contains(msg, "permission"):
		return "permission"
	case strings.Contains(msg, "readonly"), strings.Contains(msg, "config file"):
		return "read_only"
	default:
		return "redis_error"
	}
}

func (h *Handler) GetRedisPersistence(c *gin.Context) {
	p := h.redisPersistence
	if p == nil {
		c.JSON(200, gin.H{"available": false})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 4*time.Second)
	defer cancel()
	record, err := h.db.RedisPersistenceRecord(ctx, p.Target)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	current, readErr := p.Runtime(ctx)
	drift := readErr == nil && len(record.Owned) > 0 && !redisMatches(current, record.Owned)
	c.JSON(200, gin.H{"available": true, "drift": drift, "child_io": p.ChildIO(), "encoding": p.Encoding, "target": p.Target, "managed": p.Managed, "allow_persist": p.CanRewrite, "runtime": current, "read_error": redisManagementError(readErr), "record": record, "export": cache.RedisConfigSnippet(record.Draft), "sample": h.redisPerformance.Load()})
}

type redisPersistenceChange struct {
	Revision int64             `json:"revision"`
	Action   string            `json:"action"`
	Values   map[string]string `json:"values"`
}

func (h *Handler) ChangeRedisPersistence(c *gin.Context) {
	p := h.redisPersistence
	if p == nil {
		c.JSON(409, gin.H{"error": "当前响应缓存未使用 Redis"})
		return
	}
	var req redisPersistenceChange
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8192)
	if err := c.ShouldBindJSON(&req); err != nil || req.Revision < 0 {
		c.JSON(400, gin.H{"error": "无效的 Redis 配置"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 8*time.Second)
	defer cancel()
	state, err := h.db.RedisPersistenceRecord(ctx, p.Target)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	conflict := func() { c.JSON(409, gin.H{"error": "运行值或配置版本已变更，请重新加载"}) }
	if state.Revision != req.Revision {
		conflict()
		return
	}
	save := func(st database.RedisPersistenceRecord) (database.RedisPersistenceRecord, bool) {
		// The command may already have taken effect when the browser disconnects.
		saveCtx, done := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer done()
		updated, e := h.db.SaveRedisPersistenceRecord(saveCtx, p.Target, st.Revision, st)
		if errors.Is(e, database.ErrRedisPersistenceConflict) {
			conflict()
		} else if e != nil {
			writeInternalError(c, e)
		}
		return updated, e == nil
	}
	if state.Operation != "" && req.Action != "reconcile" {
		conflict()
		return
	}
	current, readErr := p.Runtime(ctx)
	if req.Action == "draft" {
		desired, e := cache.ValidateRedisPersistence(req.Values)
		if e != nil {
			c.JSON(400, gin.H{"error": e.Error()})
			return
		}
		state.Draft = desired
		state.Baseline, _ = redisSelected(current, redisDraftTarget(state))
		state.Status = "draft"
		if len(desired) == 0 && len(state.Owned) == 0 {
			state.Status = "inherit"
		}
		saved, ok := save(state)
		if ok {
			c.JSON(200, saved)
		}
		return
	}
	if readErr != nil {
		c.JSON(503, gin.H{"error": redisManagementError(readErr)})
		return
	}
	if req.Action == "reconcile" {
		if state.Operation == "" || time.Now().Unix()-state.Started < 30 {
			conflict()
			return
		}
		// A lost reply is reconciled by observation. Never resend a Redis command.
		state = finishRedisChange(state, current, nil, false)
		saved, ok := save(state)
		if ok {
			c.JSON(200, saved)
		}
		return
	}
	if !p.Managed {
		c.JSON(403, gin.H{"error": "部署未开启 Redis 管理"})
		return
	}
	var target map[string]string
	switch req.Action {
	case "apply":
		target = redisDraftTarget(state)
		if len(target) == 0 || state.Baseline == nil {
			conflict()
			return
		}
		if !redisMatches(current, state.Baseline) {
			conflict()
			return
		}
		for k, v := range state.Owned {
			if _, stillSelected := state.Draft[k]; !stillSelected && current[k] != v {
				conflict()
				return
			}
		}
	case "rollback":
		if len(state.Previous) == 0 || !redisMatches(current, state.Applied) {
			conflict()
			return
		}
		target = state.Previous
	case "persist":
		if !p.CanRewrite {
			c.JSON(403, gin.H{"error": "部署未授权写入 redis.conf"})
			return
		}
		if len(state.Applied) == 0 || !redisMatches(current, state.Applied) || !redisMatches(current, state.Owned) {
			conflict()
			return
		}
		target = state.Applied
	default:
		c.JSON(400, gin.H{"error": "未知操作"})
		return
	}
	state.Prior, _ = redisSelected(current, target)
	state.Intent = target
	state.Operation = req.Action
	state.Started = time.Now().Unix()
	state, ok := save(state)
	if !ok {
		return
	}
	if req.Action == "persist" {
		err = p.Persist(ctx)
	} else if !maps.Equal(state.Prior, target) {
		err = p.Apply(ctx, target)
	}
	readCtx, finish := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer finish()
	observed, e := p.Runtime(readCtx)
	if e != nil {
		c.JSON(503, gin.H{"error": "应用结果待核对", "record": state})
		return
	}
	state = finishRedisChange(state, observed, err, true)
	saved, ok := save(state)
	if ok {
		c.JSON(200, saved)
	}
}

func finishRedisChange(s database.RedisPersistenceRecord, actual map[string]string, commandErr error, hasReply bool) database.RedisPersistenceRecord {
	s.LastResult = redisManagementError(commandErr)
	matched := redisMatches(actual, s.Intent)
	switch {
	case s.Operation == "persist":
		s.Persistent = hasReply && commandErr == nil && matched
		if s.Persistent {
			s.Status = "persisted"
		} else {
			s.Status = "persistence_unconfirmed"
		}
	case matched:
		recordRedisChanges(&s, actual)
		s.Baseline, _ = redisSelected(actual, redisDraftTarget(s))
		s.Status = "runtime"
		if len(s.Owned) == 0 && len(s.Draft) == 0 {
			s.Status = "inherit"
		} else if s.Persistent {
			s.Status = "persisted"
		}
	case redisMatches(actual, s.Prior):
		s.Status = "failed"
	default:
		// Preserve a recovery point only for fields observed at our requested
		// value. A third-party edit is never included in an automatic rollback.
		recordRedisChanges(&s, actual)
		s.Status = "conflict"
	}
	s.Operation = ""
	s.Intent = nil
	s.Prior = nil
	s.Started = 0
	return s
}

func recordRedisChanges(s *database.RedisPersistenceRecord, actual map[string]string) {
	previous, applied := make(map[string]string), make(map[string]string)
	if s.Original == nil {
		s.Original = make(map[string]string)
	}
	if s.Owned == nil {
		s.Owned = make(map[string]string)
	}
	for k, want := range s.Intent {
		observed, ok := actual[k]
		if !ok || observed != want || s.Prior[k] == observed {
			continue
		}
		previous[k], applied[k] = s.Prior[k], observed
		if _, managed := s.Owned[k]; !managed {
			s.Original[k] = s.Prior[k]
		}
		if observed == s.Original[k] {
			delete(s.Original, k)
			delete(s.Owned, k)
		} else {
			s.Owned[k] = observed
		}
	}
	if len(applied) > 0 {
		s.Previous, s.Applied = previous, applied
		s.Persistent = false
	}
}

// Single-flight sampling is independent of the Go/HTTP performance sampler.
func (h *Handler) redisPerformancePoint() *cache.RedisPersistenceSample {
	if h.redisPersistence == nil {
		return nil
	}
	latest := h.redisPerformance.Load()
	if (latest == nil || time.Since(latest.At) >= 4*time.Second) && h.redisSampling.CompareAndSwap(false, true) {
		go func() {
			defer h.redisSampling.Store(false)
			ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
			defer cancel()
			h.redisPerformance.Store(h.redisPersistence.Sample(ctx, latest))
		}()
	}
	return latest
}

func (h *Handler) ChangeRedisChildIO(c *gin.Context) {
	p := h.redisPersistence
	if p == nil || !p.ChildIO().Writable {
		c.JSON(403, gin.H{"error": "部署未启用独立的后台限速"})
		return
	}
	var input struct {
		Kind     string `json:"kind"`
		Expected string `json:"expected"`
		Limit    string `json:"limit"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1024)
	if c.ShouldBindJSON(&input) != nil || input.Expected == "" || input.Limit == "" {
		c.JSON(400, gin.H{"error": "无效的限速参数"})
		return
	}
	var mib *int64
	if input.Limit != "max" {
		n, err := strconv.ParseInt(input.Limit, 10, 64)
		if err != nil || n < 1 || n > 4096 {
			c.JSON(400, gin.H{"error": "限速应为 1–4096 MiB/s"})
			return
		}
		mib = &n
	}
	if err := p.SetChildIOLimit(input.Kind, input.Expected, mib); err != nil {
		if errors.Is(err, cache.ErrRedisIOLimitConflict) {
			c.JSON(409, gin.H{"error": err.Error()})
		} else {
			c.JSON(400, gin.H{"error": "后台限速未能应用，请检查部署授权和设备"})
		}
		return
	}
	c.JSON(200, p.ChildIO())
}
