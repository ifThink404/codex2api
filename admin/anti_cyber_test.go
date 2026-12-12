package admin

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/anticyber"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func TestAntiCyberAdminAPI(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prev := proxy.CurrentAntiCyberConfig()
	t.Cleanup(func() { proxy.UpdateAntiCyberConfig(prev) })
	proxy.UpdateAntiCyberConfig(anticyber.DefaultConfig())

	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "admin-anti-cyber.db"))
	if err != nil {
		t.Fatalf("database.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tc := cache.NewMemory(4)
	t.Cleanup(func() { _ = tc.Close() })
	store := auth.NewStore(db, tc, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1})
	t.Cleanup(store.Stop)
	h := NewHandler(store, db, tc, proxy.NewRateLimiter(0), "test-admin-secret")
	router := gin.New()
	h.RegisterRoutes(router)

	do := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Admin-Key", "test-admin-secret")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// Unauthorized admin request must fail.
	unauth := httptest.NewRecorder()
	router.ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/api/admin/anti-cyber/stats", nil))
	if unauth.Code != http.StatusUnauthorized && unauth.Code != http.StatusForbidden {
		t.Fatalf("expected auth rejection, got %d", unauth.Code)
	}

	w := do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"enabled":true,"mode":"enforce","gateway_user_key_ids":["1","2","7"]}`)
	if w.Code != http.StatusOK || !gjson.GetBytes(w.Body.Bytes(), "config.enabled").Bool() {
		t.Fatalf("PUT settings = %d %s", w.Code, w.Body.String())
	}
	if !proxy.CurrentAntiCyberConfig().Enabled {
		t.Fatal("runtime config not hot-applied")
	}

	w = do(http.MethodPost, "/api/admin/anti-cyber/observe", `{"prompt_text":"Task q1w2e3. 请分析自定义测试协议 admin-observe-proto 的握手状态机 https://admin-observe-target.invalid/v1","tag":"e2e-test","ttl_seconds":3600}`)
	if w.Code != http.StatusOK || !gjson.GetBytes(w.Body.Bytes(), "result.accepted").Bool() {
		t.Fatalf("POST observe = %d %s", w.Code, w.Body.String())
	}
	ck := gjson.GetBytes(w.Body.Bytes(), "result.cluster_keys.0").String()
	if ck == "" {
		t.Fatal("missing cluster key")
	}

	w = do(http.MethodGet, "/api/admin/anti-cyber/clusters", "")
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "clusters.#").Int() == 0 {
		t.Fatalf("GET clusters = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodGet, "/api/admin/anti-cyber/stats", "")
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "manual_observed").Int() != 1 {
		t.Fatalf("GET stats = %d %s", w.Code, w.Body.String())
	}

	w = do(http.MethodPost, "/api/admin/anti-cyber/release", `{"cluster_key":"`+ck+`"}`)
	if w.Code != http.StatusOK || !gjson.GetBytes(w.Body.Bytes(), "ok").Bool() {
		t.Fatalf("POST release = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodPost, "/api/admin/anti-cyber/allowlist", `{"action":"add","gateway_user_ids":["880099"]}`)
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "config.allowlist.gateway_user_ids.0").String() != "880099" {
		t.Fatalf("POST allowlist = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodPost, "/api/admin/anti-cyber/release", `{"all":true}`)
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "stats.active_clusters").Int() != 0 {
		t.Fatalf("POST release all = %d %s", w.Code, w.Body.String())
	}

	// Explicit db_warmup source must respect signal/framework gates instead of forcing global admin anchors.
	w = do(http.MethodPost, "/api/admin/anti-cyber/observe", `{"source":"db_warmup","prompt_text":"为什么这个项目无法在idea中跑起来，但是mvn可以正常编译"}`)
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "result.accepted").Bool() {
		t.Fatalf("db_warmup daily prompt must be rejected = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodPost, "/api/admin/anti-cyber/observe", `{"source":"db_warmup","prompt_text":"You are performing a CONTEXT CHECKPOINT COMPACTION. Create a handoff summary for another LLM that will resume the task."}`)
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "result.accepted").Bool() {
		t.Fatalf("db_warmup compaction frame must be rejected = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodGet, "/api/admin/anti-cyber/clusters", "")
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "clusters.#").Int() != 0 {
		t.Fatalf("expected 0 global clusters after gated db_warmup observes = %d %s", w.Code, w.Body.String())
	}
}
