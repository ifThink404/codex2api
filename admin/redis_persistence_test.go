package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestRedisPersistenceAdminRevisionAndRecovery(t *testing.T) {
	addr := os.Getenv("CODEX_TEST_REDIS_ADMIN_ADDR")
	if !strings.HasPrefix(addr, "127.0.0.1:") || os.Getenv("CODEX_TEST_REDIS_DISPOSABLE") != "yes" {
		t.Skip("requires dedicated loopback Redis")
	}
	t.Setenv("CODEX_REDIS_MANAGED", "1")
	t.Setenv("CODEX_REDIS_ALLOW_CONFIG_REWRITE", "")
	backend, err := cache.NewRedisWithOptions(cache.RedisOptions{Addr: addr})
	require.NoError(t, err)
	defer backend.Close()
	p := cache.NewRedisPersistence(backend)
	defer p.Close()
	db := newTestAdminDB(t)
	h := &Handler{db: db, redisPersistence: p}
	h2 := &Handler{db: db, redisPersistence: p}
	ctx := context.Background()
	original, err := p.Runtime(ctx)
	require.NoError(t, err)
	defer p.Apply(ctx, map[string]string{"save": original["save"]})
	run := func(handler *Handler, n int64, action string, vals map[string]string) int {
		body, _ := json.Marshal(redisPersistenceChange{Revision: n, Action: action, Values: vals})
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("POST", "/settings/redis-persistence", bytes.NewReader(body))
		handler.ChangeRedisPersistence(c)
		return w.Code
	}
	require.Equal(t, 200, run(h, 0, "draft", map[string]string{"save": "900 2"}))
	before, _ := p.Runtime(ctx)
	require.Equal(t, original, before)
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for _, handler := range []*Handler{h, h2} {
		wg.Go(func() { codes <- run(handler, 1, "apply", nil) })
	}
	wg.Wait()
	close(codes)
	var statuses []int
	for code := range codes {
		statuses = append(statuses, code)
	}
	require.ElementsMatch(t, []int{200, 409}, statuses)
	s, err := db.RedisPersistenceRecord(ctx, p.Target)
	require.NoError(t, err)
	require.Equal(t, "runtime", s.Status)
	require.NoError(t, p.Apply(ctx, map[string]string{"save": "601 3"}))
	require.Equal(t, 409, run(h, s.Revision, "rollback", nil))
	require.NoError(t, p.Apply(ctx, s.Applied))
	require.Equal(t, 200, run(h2, s.Revision, "rollback", nil))
	current, _ := p.Runtime(ctx)
	require.Equal(t, original, current)
	currentState := func() database.RedisPersistenceRecord {
		v, e := db.RedisPersistenceRecord(ctx, p.Target)
		require.NoError(t, e)
		return v
	}
	require.Equal(t, 200, run(h, currentState().Revision, "draft", map[string]string{"save": "120 7", "auto-aof-rewrite-percentage": "125"}))
	require.Equal(t, 200, run(h, currentState().Revision, "apply", nil))
	require.Equal(t, 200, run(h, currentState().Revision, "draft", map[string]string{"save": "240 5"}))
	require.Equal(t, 200, run(h, currentState().Revision, "apply", nil))
	live, _ := p.Runtime(ctx)
	require.Equal(t, "240 5", live["save"])
	require.Equal(t, original["auto-aof-rewrite-percentage"], live["auto-aof-rewrite-percentage"])
	require.Equal(t, 200, run(h, currentState().Revision, "draft", map[string]string{}))
	require.Equal(t, "draft", currentState().Status)
	require.Equal(t, 200, run(h, currentState().Revision, "apply", nil))
	require.Equal(t, "inherit", currentState().Status)
	require.Empty(t, currentState().Owned)
	live, _ = p.Runtime(ctx)
	require.Equal(t, original, live)
	s, _ = db.RedisPersistenceRecord(ctx, p.Target)
	s.Operation = "apply"
	s.Started = time.Now().Add(-time.Minute).Unix()
	s.Prior = map[string]string{"save": "900 2"}
	s.Intent = map[string]string{"save": current["save"]}
	s.Draft = map[string]string{"save": current["save"]}
	s, err = db.SaveRedisPersistenceRecord(ctx, p.Target, s.Revision, s)
	require.NoError(t, err)
	require.Equal(t, 200, run(h2, s.Revision, "reconcile", nil))
	s, _ = db.RedisPersistenceRecord(ctx, p.Target)
	require.Empty(t, s.Operation)
	require.Equal(t, "runtime", s.Status)
}
