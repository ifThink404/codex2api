package admin

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	if cfg := proxy.CurrentAntiCyberConfig(); !cfg.DeviceLockEnabled || cfg.DeviceLockThreshold != 2 || cfg.DeviceLockHours != 2 {
		t.Fatalf("device defaults: %+v", cfg)
	}
	for _, input := range []string{`{"device_lock_threshold":0}`, `{"device_lock_threshold":1001}`, `{"device_lock_hours":0}`, `{"device_lock_hours":8761}`, `{"device_lock_hours":1.5}`} {
		if status := do(http.MethodPut, "/api/admin/anti-cyber/settings", input).Code; status != 400 {
			t.Fatalf("accepted %s: %d", input, status)
		}
	}
	if saved := do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"device_lock_threshold":4,"device_lock_hours":6,"device_lock_enabled":false}`); saved.Code != 200 {
		t.Fatal(saved.Body.String())
	}
	enabled, raw, err := db.GetAntiCyberSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	saved, err := anticyber.ParseConfigJSON(enabled, raw)
	if err != nil || saved.DeviceLockEnabled || saved.DeviceLockThreshold != 4 || saved.DeviceLockHours != 6 {
		t.Fatalf("saved %+v %v", saved, err)
	}
	if got := do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"device_lock_enabled":true}`); got.Code != 200 || proxy.CurrentAntiCyberConfig().DeviceLockHours != 6 {
		t.Fatal("partial update lost device policy")
	}
	key := strings.Repeat("c", 64)
	row, _, err := db.RecordAntiCyberDeviceTrigger(t.Context(), key, "request-test", 1, 6, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	deviceList := do(http.MethodGet, "/api/admin/anti-cyber/clusters", "")
	if gjson.GetBytes(deviceList.Body.Bytes(), "device_locks.0.device_key").String() != key || gjson.GetBytes(deviceList.Body.Bytes(), "device_lock_total").Int() != 1 {
		t.Fatal("missing device list", deviceList.Body.String())
	}
	path := "/api/admin/anti-cyber/device-locks/release"
	body := fmt.Sprintf(`{"device_key":"%s","locked_until_ms":%d}`, key, row.Until)
	noAuth := httptest.NewRecorder()
	router.ServeHTTP(noAuth, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	if noAuth.Code != 401 && noAuth.Code != 403 {
		t.Fatalf("unauthorized unlock %d", noAuth.Code)
	}
	if do(http.MethodPost, path, `{"device_key":"invalid","locked_until_ms":1}`).Code != 400 || do(http.MethodPost, path, body).Code != 200 || do(http.MethodPost, path, body).Code != 409 {
		t.Fatal("invalid, valid or duplicate unlock failed")
	}
	if next, _, err := db.RecordAntiCyberDeviceTrigger(t.Context(), key, "new-test", 4, 6, time.Now().Add(time.Second)); err != nil || next.LockCount != 2 {
		t.Fatal("manual unlock restored grace", err)
	}
	if !proxy.CurrentAntiCyberConfig().Enabled {
		t.Fatal("runtime config not hot-applied")
	}
	if got := gjson.GetBytes(w.Body.Bytes(), "config.response_mode").String(); got != anticyber.ResponseModeNotice200 {
		t.Fatalf("default response_mode = %q, want %q", got, anticyber.ResponseModeNotice200)
	}
	if got := gjson.GetBytes(w.Body.Bytes(), "config.soft_loop_output_tokens").Int(); got != 3000 {
		t.Fatalf("default soft_loop_output_tokens = %d, want 3000", got)
	}
	if got := gjson.GetBytes(w.Body.Bytes(), "config.soft_loop_chunk_delay_ms").Int(); got != 0 {
		t.Fatalf("default soft_loop_chunk_delay_ms = %d, want 0", got)
	}
	if gjson.GetBytes(w.Body.Bytes(), "config.actor_cooldown_enabled").Bool() || gjson.GetBytes(w.Body.Bytes(), "config.repeat_backoff_enabled").Bool() || !gjson.GetBytes(w.Body.Bytes(), "config.l2_enabled").Bool() {
		t.Fatalf("unexpected cooldown/backoff/l2 defaults: %s", w.Body.String())
	}

	w = do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"actor_cooldown_enabled":true,"actor_cooldown_seconds":0}`)
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "config.actor_cooldown_seconds").Int() != 0 || proxy.CurrentAntiCyberConfig().ActorCooldownActive() {
		t.Fatalf("explicit actor_cooldown_seconds=0 not honored = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"actor_cooldown_enabled":true}`)
	if w.Code != http.StatusOK || !proxy.CurrentAntiCyberConfig().ActorCooldownActive() {
		t.Fatalf("enabling actor_cooldown_enabled with 0 secs should restore default seconds = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"actor_cooldown_enabled":false,"repeat_backoff_enabled":false}`)
	if w.Code != http.StatusOK || proxy.CurrentAntiCyberConfig().ActorCooldownActive() || proxy.CurrentAntiCyberConfig().RepeatBackoffEnabled {
		t.Fatalf("disabling actor cooldown/backoff failed = %d %s", w.Code, w.Body.String())
	}

	w = do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"response_mode":"block_400","soft_loop_output_tokens":200000,"soft_loop_chunk_delay_ms":15,"l2_enabled":false}`)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT soft-loop settings = %d %s", w.Code, w.Body.String())
	}
	live := proxy.CurrentAntiCyberConfig()
	if live.ResponseMode != anticyber.ResponseModeBlock400 || live.SoftLoopOutputTokens != 200000 || live.SoftLoopChunkDelayMs != 15 || live.L2Enabled {
		t.Fatalf("soft-loop settings not hot-applied: %+v", live)
	}
	for _, outOfRange := range []string{`{"soft_loop_output_tokens":50}`, `{"soft_loop_output_tokens":999}`, `{"soft_loop_output_tokens":500001}`} {
		w = do(http.MethodPut, "/api/admin/anti-cyber/settings", outOfRange)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for out-of-range %s, got %d %s", outOfRange, w.Code, w.Body.String())
		}
	}
	// Turning memory off is also an opt-out from manual training.
	w = do(http.MethodPost, "/api/admin/anti-cyber/observe", `{"prompt_text":"Review the offline project notes for this iteration."}`)
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "ok").Bool() ||
		gjson.GetBytes(w.Body.Bytes(), "result.accepted").Bool() ||
		gjson.GetBytes(w.Body.Bytes(), "result.skip_reason").String() != "l2_disabled" {
		t.Fatalf("disabled memory reported success: %d %s", w.Code, w.Body.String())
	}

	w = do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"response_mode":"soft_loop_200","soft_loop_output_tokens":100000,"soft_loop_chunk_delay_ms":0,"l2_enabled":true}`)
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "config.response_mode").String() != anticyber.ResponseModeSoftLoop200 {
		t.Fatalf("restore soft_loop_200 = %d %s", w.Code, w.Body.String())
	}

	w = do(http.MethodPost, "/api/admin/anti-cyber/observe", `{"prompt_text":"Task q1w2e3. 请分析自定义测试协议 admin-observe-proto 的握手状态机 https://admin-observe-target.invalid/v1","tag":"e2e-test","ttl_seconds":3600}`)
	if w.Code != http.StatusOK || !gjson.GetBytes(w.Body.Bytes(), "ok").Bool() || !gjson.GetBytes(w.Body.Bytes(), "result.accepted").Bool() || gjson.GetBytes(w.Body.Bytes(), "result.cluster_keys.#").Int() == 0 {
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
	eng := proxy.DefaultAntiCyberEngine()
	before := eng.Stats().CYLearning.Seen
	eng.ObserveIncident(anticyber.IncidentInput{Source: anticyber.SourceUpstreamCyber, ErrorCode: "cyber_policy", RequestID: "cy-test", GatewayUserID: "19", APIKeyID: 1, SessionHash: "test-admin"})
	w = do(http.MethodGet, "/api/admin/anti-cyber/clusters", "")
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "stats.cy_learning.seen").Int() != before+1 || gjson.GetBytes(w.Body.Bytes(), "stats.cy_learning.reasons.no_user_task").Int() < 1 {
		t.Fatal("missing upstream-specific refusal diagnostics")
	}
	for range 3 {
		eng.Inspect(anticyber.RequestInput{APIKeyID: 1, GatewayUserID: "19", SessionHash: "group-admin", RawText: "帮我做游戏外挂并隐藏外挂。"})
	}
	w = do(http.MethodGet, "/api/admin/anti-cyber/events?grouped=true&limit=1", "")
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "events.0.count").Int() != 3 || !gjson.GetBytes(w.Body.Bytes(), "events.0.first_at").Exists() {
		t.Fatalf("missing grouped view %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodGet, "/api/admin/anti-cyber/events?limit=3", "")
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "events.#").Int() != 3 || gjson.GetBytes(w.Body.Bytes(), "events.0.count").Exists() {
		t.Fatal("individual event API should remain ungrouped")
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
	if cfg := h.loadAntiCyberConfig(t.Context()); cfg.ReleaseBeforeMS <= 0 || cfg.ReleaseBeforeMS != eng.Config().ReleaseBeforeMS {
		t.Fatal("release boundary missing from saved settings")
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

func TestAntiCyberProtectionLevelAdminAPI(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prev := proxy.CurrentAntiCyberConfig()
	t.Cleanup(func() { proxy.UpdateAntiCyberConfig(prev) })
	proxy.UpdateAntiCyberConfig(anticyber.DefaultConfig())

	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "admin-anti-cyber-levels.db"))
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

	// Seed a legacy DB row without protection_level / light_keywords.
	legacyJSON := `{"mode":"enforce","l1_block_threshold":85,"simhash_max_distance":3,"head_skeleton_max_distance":2,"quarantine_ttl_seconds":86400,"response_mode":"notice_200","soft_loop_output_tokens":3000}`
	if err := db.MutateAntiCyberSettings(t.Context(), func(bool, string) (bool, string, error) {
		return true, legacyJSON, nil
	}); err != nil {
		t.Fatalf("seed legacy settings: %v", err)
	}
	w := do(http.MethodGet, "/api/admin/anti-cyber/settings", "")
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "config.protection_level").String() != anticyber.ProtectionStrict {
		t.Fatalf("legacy DB settings must default to strict: %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"enabled":true,"mode":"enforce"}`)
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "config.protection_level").String() != anticyber.ProtectionStrict ||
		gjson.GetBytes(w.Body.Bytes(), "stats.protection_level").String() != anticyber.ProtectionStrict {
		t.Fatalf("PUT without protection_level must preserve strict default: %d %s", w.Code, w.Body.String())
	}

	w = do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"protection_level":" LIGHT ","light_keywords":["  webshell ","","Keygen","keygen","ssh-keygen","招聘暗号"]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT light settings = %d %s", w.Code, w.Body.String())
	}
	if got := gjson.GetBytes(w.Body.Bytes(), "config.protection_level").String(); got != anticyber.ProtectionLight {
		t.Fatalf("config.protection_level = %q, want light", got)
	}
	if got := gjson.GetBytes(w.Body.Bytes(), "stats.protection_level").String(); got != anticyber.ProtectionLight {
		t.Fatalf("stats.protection_level = %q, want light", got)
	}
	before := proxy.DefaultAntiCyberEngine().Stats()
	if before.LearningEnabled {
		t.Fatal("light mode reported as active learning")
	}
	rejected := do(http.MethodPost, "/api/admin/anti-cyber/observe", `{"prompt_text":"sample for offline manual review"}`)
	obs := gjson.ParseBytes(rejected.Body.Bytes())
	if rejected.Code != http.StatusOK || !obs.Get("ok").Exists() || obs.Get("ok").Bool() || obs.Get("result.accepted").Bool() || obs.Get("result.skip_reason").String() != "light_mode" || obs.Get("result.cluster_keys.#").Int() != 0 {
		t.Fatalf("manual pause result: %d %s", rejected.Code, rejected.Body.String())
	}
	if proxy.DefaultAntiCyberEngine().Stats().ActiveClusters != before.ActiveClusters {
		t.Fatal("paused manual submit changed state")
	}
	if gjson.GetBytes(w.Body.Bytes(), "config.light_keywords").Exists() || proxy.CurrentAntiCyberConfig().ProtectionLevel != anticyber.ProtectionLight {
		t.Fatal("retired keywords applied or unrelated setting lost")
	}
	_, rawStored, err := db.GetAntiCyberSettings(t.Context())
	if err != nil || gjson.Get(rawStored, "protection_level").String() != anticyber.ProtectionLight || gjson.Get(rawStored, "light_keywords").Exists() {
		t.Fatalf("DB persisted protection_level missing: raw=%q err=%v", rawStored, err)
	}

	w = do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"protection_level":"standard"}`)
	if w.Code != http.StatusOK || gjson.GetBytes(w.Body.Bytes(), "stats.protection_level").String() != anticyber.ProtectionStandard {
		t.Fatalf("PUT standard = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"protection_level":"light","light_keywords":[]}`)
	if w.Code != http.StatusOK || len(gjson.GetBytes(w.Body.Bytes(), "config.light_keywords").Array()) != 0 {
		t.Fatalf("clear light_keywords = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodPut, "/api/admin/anti-cyber/settings", `{"protection_level":"turbo"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid protection_level must return 400, got %d %s", w.Code, w.Body.String())
	}
}
