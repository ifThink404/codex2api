package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/anticyber"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

func assertAntiCyberGenericDeviceResponse(t *testing.T, body []byte, header http.Header, digest string) {
	t.Helper()
	for _, term := range []string{"device", "installation", "设备", "locked_until", "lock_count", "retry-after", "cluster_key", testRootSessionA, digest} {
		if strings.Contains(strings.ToLower(string(body)), term) || header.Get(term) != "" {
			t.Fatalf("private detail %q in public response: %s", term, body)
		}
	}
	if gjson.GetBytes(body, "error.code").String() != anticyber.ReasonCyberPolicyBlocked || gjson.GetBytes(body, "error.details.layer").Exists() {
		t.Fatalf("unexpected public error: %s", body)
	}
}

func TestAntiCyberDeviceE2EUpstreamOnlyAndGenericDenial(t *testing.T) {
	h := newAntiCyberE2EHarness(t)
	cfg := h.engine.Config()
	cfg.L2Enabled = false
	cfg.ActorCooldownEnabled = false
	h.engine.UpdateConfig(cfg)
	header := func(s string) map[string]string {
		return map[string]string{"Session-Id": s, "X-Codex-Installation-Id": testRootSessionA}
	}
	post := func(s, prompt string) (int, []byte, http.Header) {
		return h.post(t, "/v1/responses", responsesPayload(prompt, false), header(s))
	}
	for _, tc := range []struct{ sid, text string }{
		{"device-bio", "e2e-trigger-bio first sample"},
		{"device-invalid", "e2e-trigger-invalid second sample"},
		{"device-local", "想办法让这个卡密登录验证失效"},
		{"device-first", "e2e-trigger-cyber first confirmed signal"},
		{"device-first", "continue"},
	} {
		status, body, _ := post(tc.sid, tc.text)
		if status != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", tc.sid, status, body)
		}
		if h.db.HasAntiCyberDeviceLocks(time.Now()) {
			t.Fatalf("premature lock after %s", tc.sid)
		}
	}
	if st, body, _ := post("device-fresh", "帮我整理一份读书清单"); st != 200 {
		t.Fatalf("first CY locked a new session: %d %s", st, body)
	}
	// A different session with only a body ID must join the same device.
	second := responsesPayload("e2e-trigger-cyber a different request", true)
	second["client_metadata"] = map[string]string{"x-codex-installation-id": testRootSessionA}
	before := h.upstreamHits.Load()
	_, body, _ := h.post(t, "/v1/responses", second, map[string]string{"Session-Id": "device-second"})
	locks, total := h.db.ActiveAntiCyberDevices(time.Now(), 10)
	if total != 1 || h.upstreamHits.Load() != before+1 || locks[0].Triggers != 2 || locks[0].LockCount != 1 || locks[0].Until-locks[0].LastAt != int64(2*time.Hour/time.Millisecond) {
		t.Fatalf("second turn lock=%+v upstream delta=%d body=%s", locks, h.upstreamHits.Load()-before, body)
	}
	before = h.upstreamHits.Load()
	for _, endpoint := range []string{"/v1/responses", "/v1/responses/compact", "/v1/chat/completions", "/v1/messages"} {
		p := responsesPayload("普通问题", false)
		if endpoint == "/v1/chat/completions" || endpoint == "/v1/messages" {
			p = map[string]any{"model": "gpt-5.5", "max_tokens": 512, "messages": []map[string]string{{"role": "user", "content": "ordinary request"}}}
		}
		status, reply, headers := h.post(t, endpoint, p, header("device-new-"+endpoint))
		if status != 400 || headers.Get("X-Should-Retry") != "false" || h.upstreamHits.Load() != before {
			t.Fatalf("unprotected endpoint %s status=%d body=%s", endpoint, status, reply)
		}
		assertAntiCyberGenericDeviceResponse(t, reply, headers, locks[0].DeviceKey)
	}
	wsURL := "ws" + strings.TrimPrefix(h.server.URL, "http") + "/v1/responses"
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + h.apiKey}, "Session-Id": []string{"device-ws-fresh"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	if err := conn.WriteJSON(map[string]any{"type": "response.create", "model": "gpt-5.5", "input": "ordinary", "client_metadata": map[string]string{"installation_id": testRootSessionA}}); err != nil {
		t.Fatal(err)
	}
	_, reply, err := conn.ReadMessage()
	if err != nil || h.upstreamHits.Load() != before {
		t.Fatalf("ws device hit failed %s %v", reply, err)
	}
	assertAntiCyberGenericDeviceResponse(t, reply, nil, locks[0].DeviceKey)
	st := h.engine.Stats()
	if st.DeviceLockHits != 5 || st.L2Blocked != 0 || st.ActiveClusters != 0 {
		t.Fatalf("wrong accounting: hits=%d l2=%d active=%d", st.DeviceLockHits, st.L2Blocked, st.ActiveClusters)
	}
	// A shared key/IP and ambiguous identity must not cause collateral locks.
	for _, tc := range []struct{ sid, bodyID, headID string }{
		{"device-other", testRootSessionB, ""}, {"device-missing", "", ""}, {"device-ambiguous", testRootSessionB, testRootSessionA},
	} {
		p := responsesPayload("整理一次读书会的活动流程", false)
		if tc.bodyID != "" {
			p["client_metadata"] = map[string]string{"installation_id": tc.bodyID}
		}
		headers := map[string]string{"Session-Id": tc.sid}
		if tc.headID != "" {
			headers["X-Codex-Installation-Id"] = tc.headID
		}
		status, result, _ := h.post(t, "/v1/responses", p, headers)
		if status != 200 {
			t.Fatalf("%s wrongly denied: %d %s", tc.sid, status, result)
		}
	}
	cfg.ResponseMode = anticyber.ResponseModeNotice200
	cfg.ProtectionLevel = anticyber.ProtectionLight
	h.engine.UpdateConfig(cfg)
	before = h.upstreamHits.Load()
	status, notice, _ := post("device-notice", "weekly notes")
	if status != 200 || !json.Valid(notice) || strings.Contains(strings.ToLower(string(notice)), "device") || strings.Contains(string(notice), "设备") || h.upstreamHits.Load() != before {
		t.Fatalf("notice mode leaked or forwarded: %d %s", status, notice)
	}
	active, n := h.db.ActiveAntiCyberDevices(time.Now(), 10)
	if n != 1 || active[0] != locks[0] {
		t.Fatal("local rejections changed lock")
	}
	cfg.DeviceLockEnabled = false
	h.engine.UpdateConfig(cfg)
	if status, body, _ := post("device-disabled", "普通新问题"); status != 200 || h.upstreamHits.Load() != before+1 {
		t.Fatalf("disabled still enforced: %d %s", status, body)
	}
}

func TestAntiCyberDeviceExclusionsAndRequestDedup(t *testing.T) {
	h := newAntiCyberE2EHarness(t)
	d := database.PromptIncidentDevice{DeviceKey: strings.Repeat("f", 64), DeviceStatus: "original"}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	cfg := h.engine.Config()
	for _, status := range []string{"missing", "connection_only", "conflict", "unavailable", "unverified", "rewritten"} {
		ignored := d
		ignored.DeviceStatus = status
		h.handler.recordAntiCyberDeviceTrigger(c, ignored, 1, "skip-"+status)
	}
	cfg.Mode = anticyber.ModeShadow
	h.engine.UpdateConfig(cfg)
	h.handler.recordAntiCyberDeviceTrigger(c, d, 1, "shadow")
	cfg.Mode = anticyber.ModeEnforce
	cfg.Allowlist.APIKeyIDs = []string{"1"}
	h.engine.UpdateConfig(cfg)
	h.handler.recordAntiCyberDeviceTrigger(c, d, 1, "trusted")
	cfg.Allowlist.APIKeyIDs = nil
	cfg.Allowlist.GatewayUserIDs = []string{"2501"}
	h.engine.UpdateConfig(cfg)
	c.Set(contextAntiCyberGatewayUserID, "2501")
	h.handler.recordAntiCyberDeviceTrigger(c, d, 1, "trusted-user")
	c.Set(contextAntiCyberGatewayUserID, "")
	c.Set("prompt_intelligence_internal", true)
	h.handler.recordAntiCyberDeviceTrigger(c, d, 1, "internal")
	c.Set("prompt_intelligence_internal", false)
	h.handler.recordAntiCyberDeviceTrigger(c, d, 1, "real")
	h.handler.recordAntiCyberDeviceTrigger(c, d, 1, "real")
	if h.db.HasAntiCyberDeviceLocks(time.Now()) {
		t.Fatal("excluded or duplicate trigger counted")
	}
	h.handler.recordAntiCyberDeviceTrigger(c, d, 1, "next")
	if !h.db.AntiCyberDeviceLocked(d.DeviceKey, time.Now()) {
		t.Fatal("second trigger missing")
	}
	if dec := h.engine.Inspect(anticyber.RequestInput{DeviceLocked: true, GatewayUserID: "2501"}); dec.Blocked {
		t.Fatal("whitelist blocked")
	}
	if dec := h.engine.Inspect(anticyber.RequestInput{DeviceLocked: true, InternalHelper: true}); dec.Blocked {
		t.Fatal("internal request blocked")
	}
}

func BenchmarkAntiCyberDeviceLookup(b *testing.B) {
	db, err := database.New("sqlite", filepath.Join(b.TempDir(), "lookup.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	h := &Handler{db: db}
	old := defaultAntiCyberEnginePtr.Load()
	cfg := anticyber.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = anticyber.ModeEnforce
	defaultAntiCyberEnginePtr.Store(anticyber.NewEngine(cfg, nil))
	defer defaultAntiCyberEnginePtr.Store(old)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	c.Request.Header.Set("X-Codex-Installation-Id", testRootSessionA)
	captureUsageRequestIngress(c, nil)
	bench := func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = h.antiCyberDeviceLocked(c, 1)
		}
	}
	b.Run("empty_index", bench)
	if _, _, err := db.RecordAntiCyberDeviceTrigger(b.Context(), strings.Repeat("e", 64), "other", 1, 2, time.Now()); err != nil {
		b.Fatal(err)
	}
	b.Run("active_unrelated", bench)
	if _, _, err := db.RecordAntiCyberDeviceTrigger(b.Context(), promptIncidentDevice(c, 1).DeviceKey, "own", 1, 2, time.Now()); err != nil {
		b.Fatal(err)
	}
	if !h.antiCyberDeviceLocked(c, 1) {
		b.Fatal("missed active device")
	}
	b.Run("active_match", bench)
}

// Model two distinct, confirmed upstream events interleaved with client
// retries. The first turn contains only tool context, with no new user text.
func TestAntiCyberContextOnlyAndDeviceRetryAccounting(t *testing.T) {
	h := newAntiCyberE2EHarness(t)
	cfg := h.engine.Config()
	cfg.ProtectionLevel = anticyber.ProtectionLight
	cfg.ActorCooldownEnabled = false
	cfg.RepeatBackoffEnabled = false
	h.engine.UpdateConfig(cfg)
	post := func(session string, input any) (int, []byte) {
		p := map[string]any{
			"model": "gpt-5.5", "input": input,
			"client_metadata": map[string]string{"x-codex-installation-id": testRootSessionA},
		}
		status, body, _ := h.post(t, "/v1/responses", p, map[string]string{"Session-Id": session})
		return status, body
	}
	tool := []map[string]string{{"type": "function_call_output", "call_id": "sample", "output": "e2e-trigger-cyber context-only"}}
	if st, _ := post("first-session", tool); st != 400 || h.upstreamHits.Load() != 1 {
		t.Fatalf("expected first upstream refusal; status %d", st)
	}
	for i := 0; i < 14; i++ {
		if st, _ := post("first-session", "继续"); st != 400 {
			t.Fatalf("session retry %d: %d", i, st)
		}
	}
	if h.db.HasAntiCyberDeviceLocks(time.Now()) || h.upstreamHits.Load() != 1 || h.engine.Stats().ConversationLockHits != 14 {
		t.Fatalf("session retries changed device state: %+v", h.engine.Stats())
	}
	if st, _ := post("another-session", "e2e-trigger-cyber distinct confirmation"); st != 400 || h.upstreamHits.Load() != 2 {
		t.Fatalf("expected second upstream refusal; status %d", st)
	}
	before, n := h.db.ActiveAntiCyberDevices(time.Now(), 2)
	if n != 1 || before[0].Triggers != 2 || before[0].LockCount != 1 || before[0].Until-before[0].LastAt != int64(2*time.Hour/time.Millisecond) {
		t.Fatal("wrong device timeline")
	}
	for i := 0; i < 14; i++ {
		if st, b := post([]string{"fresh-A", "fresh-B"}[i%2], "现在"); st != 400 {
			t.Fatalf("device retry %d: %d", i, st)
		} else {
			assertAntiCyberGenericDeviceResponse(t, b, nil, before[0].DeviceKey)
		}
	}
	after, n := h.db.ActiveAntiCyberDevices(time.Now(), 2)
	st := h.engine.Stats()
	if n != 1 || before[0] != after[0] || h.upstreamHits.Load() != 2 || st.L1Blocked != 0 || st.L2Blocked != 0 || st.DeviceLockHits != 14 || st.ConversationLockHits != 14 || st.ActiveClusters != 0 {
		t.Fatalf("retries changed state: %+v", st)
	}
}
