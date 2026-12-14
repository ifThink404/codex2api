package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/codex2api/security/antidistill"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const antiDistillationSettingsPath = "/api/admin/settings/anti-distillation"

func newAntiDistillationAdmin(t *testing.T) (*Handler, *gin.Engine) {
	t.Helper()
	prev := proxy.CurrentAntiDistillationConfig()
	t.Cleanup(func() {
		proxy.ResetAntiDistillationStats()
		proxy.UpdateAntiDistillationConfig(prev)
	})
	proxy.ResetAntiDistillationStats()
	proxy.UpdateAntiDistillationConfig(antidistill.DefaultConfig())

	h, _, _ := newImagesSettingsHandler(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	h.RegisterRoutes(router)
	return h, router
}

func antiDistillationRequest(router *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Admin-Key", "admin-secret")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func storedAntiDistillationConfig(t *testing.T, h *Handler) antidistill.Config {
	t.Helper()
	enabled, raw, err := h.db.GetAntiDistillationSettings(t.Context())
	require.NoError(t, err)
	var cfg antidistill.Config
	require.NoError(t, json.Unmarshal([]byte(raw), &cfg))
	require.Equal(t, enabled, cfg.Enabled)
	return cfg
}

func TestAntiDistillationAdminToggleAndPersistence(t *testing.T) {
	h, router := newAntiDistillationAdmin(t)
	w := antiDistillationRequest(router, http.MethodGet, antiDistillationSettingsPath, "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	initial := proxy.CurrentAntiDistillationConfig()
	require.False(t, initial.Enabled)
	require.Equal(t, antidistill.ModeBlock, initial.Mode)
	require.JSONEq(t, antidistill.MarshalConfigJSON(initial), gjson.Get(w.Body.String(), "config").Raw)
	// The general GET powers the settings form before its first activation.
	w = antiDistillationRequest(router, http.MethodGet, "/api/admin/settings", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.False(t, gjson.Get(w.Body.String(), "anti_distillation_enabled").Bool())
	require.JSONEq(t, antidistill.MarshalConfigJSON(initial), gjson.Get(w.Body.String(), "anti_distillation_config").String())

	// Older disabled rows can contain a blank mode. They also activate in monitor mode.
	require.NoError(t, h.db.UpdateAntiDistillationSettings(t.Context(), false, `{"mode":""}`))
	w = antiDistillationRequest(router, http.MethodPut, antiDistillationSettingsPath, `{"enabled":true,"block_threshold":65}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.True(t, gjson.Get(w.Body.String(), "enabled").Bool())
	cfg := storedAntiDistillationConfig(t, h)
	require.True(t, cfg.Enabled)
	require.Equal(t, antidistill.ModeMonitor, cfg.Mode)
	require.Equal(t, 65, cfg.BlockThreshold)
	require.Equal(t, cfg, proxy.CurrentAntiDistillationConfig())

	w = antiDistillationRequest(router, http.MethodPut, "/api/admin/settings", `{"anti_distillation_enabled":false}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.False(t, gjson.Get(w.Body.String(), "anti_distillation_enabled").Bool())
	require.False(t, storedAntiDistillationConfig(t, h).Enabled)
	w = antiDistillationRequest(router, http.MethodGet, "/api/admin/anti-distillation/stats", "")
	require.Equal(t, http.StatusOK, w.Code)
	require.False(t, gjson.Get(w.Body.String(), "config.enabled").Bool())

	// An operator may explicitly choose block before enabling the switch.
	w = antiDistillationRequest(router, http.MethodPut, antiDistillationSettingsPath, `{"mode":"block"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = antiDistillationRequest(router, http.MethodPut, antiDistillationSettingsPath, `{"enabled":true}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, antidistill.ModeBlock, storedAntiDistillationConfig(t, h).Mode)
}

func TestAntiDistillationFirstEnableAfterDisabledEdits(t *testing.T) {
	for _, tc := range []struct {
		name, editPath, edit, enablePath, enable, wantMode string
	}{
		{"general threshold then dedicated enable", "/api/admin/settings", `{"anti_distillation_config":"{\"block_threshold\":95}"}`,
			antiDistillationSettingsPath, `{"enabled":true}`, antidistill.ModeMonitor},
		{"dedicated threshold then general enable", antiDistillationSettingsPath, `{"block_threshold":95}`,
			"/api/admin/settings", `{"anti_distillation_enabled":true}`, antidistill.ModeMonitor},
		{"explicit block before first enable", "/api/admin/settings", `{"anti_distillation_config":"{\"mode\":\"block\"}"}`,
			antiDistillationSettingsPath, `{"enabled":true}`, antidistill.ModeBlock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, router := newAntiDistillationAdmin(t)
			w := antiDistillationRequest(router, http.MethodPut, tc.editPath, tc.edit)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			cfg := storedAntiDistillationConfig(t, h)
			require.False(t, cfg.Enabled)
			require.Equal(t, antidistill.ModeBlock, cfg.Mode)
			require.Equal(t, cfg, proxy.CurrentAntiDistillationConfig())

			w = antiDistillationRequest(router, http.MethodPut, tc.enablePath, tc.enable)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			cfg.Enabled, cfg.Mode = true, tc.wantMode
			require.Equal(t, cfg, storedAntiDistillationConfig(t, h))
			require.Equal(t, cfg, proxy.CurrentAntiDistillationConfig())
		})
	}
}

func TestAntiDistillationAdminV3RoundTrip(t *testing.T) {
	h, router := newAntiDistillationAdmin(t)
	w := antiDistillationRequest(router, http.MethodPut, antiDistillationSettingsPath, `{
		"enabled":true,"mode":"block","blocked_uas":[],"allowed_uas":[],"allowed_api_keys":[],"allowed_ips":[],
		"shared_proxy_cidrs":["198.51.100.0/24","2001:db8::/32"],"actor_quarantine_enabled":false,
		"near_duplicate_enabled":false,"near_duplicate_max_distance":0,"key_aggregate_enabled":false,
		"cache_eligible_min_tokens":2048,"block_cooldown_seconds":0
	}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	want := antidistill.DefaultConfig()
	want.Enabled, want.Mode, want.BlockCooldownSeconds = true, antidistill.ModeBlock, 0
	want.BlockedUAs, want.AllowedUAs, want.AllowedAPIKeys, want.AllowedIPs = []string{}, []string{}, []string{}, []string{}
	want.SharedProxyCIDRs = []string{"198.51.100.0/24", "2001:db8::/32"}
	want.ActorQuarantineEnabled, want.NearDuplicateEnabled, want.KeyAggregateEnabled = false, false, false
	want.NearDuplicateMaxDistance, want.CacheEligibleMinTokens = 0, 2048

	for _, patch := range []string{
		`{"shared_proxy_cidrs":[]}`,
		`{"block_message":"custom message"}`,
		`{"block_action":"tiered","soft_refusal_message":"Custom soft refusal.","soft_refusal_min_repeat":4}`,
		`{"virtual_pipeline_mode":"enforce"}`,
		`{"virtual_pipeline_mode":"off"}`,
	} {
		require.Equal(t, want, storedAntiDistillationConfig(t, h))
		require.Equal(t, want, proxy.CurrentAntiDistillationConfig())
		w = antiDistillationRequest(router, http.MethodGet, antiDistillationSettingsPath, "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.JSONEq(t, antidistill.MarshalConfigJSON(want), gjson.Get(w.Body.String(), "config").Raw)

		w = antiDistillationRequest(router, http.MethodPut, antiDistillationSettingsPath, patch)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.NoError(t, json.Unmarshal([]byte(patch), &want))
		require.JSONEq(t, antidistill.MarshalConfigJSON(want), gjson.Get(w.Body.String(), "config").Raw)
	}
	require.Equal(t, want, storedAntiDistillationConfig(t, h))
	require.Equal(t, want, proxy.CurrentAntiDistillationConfig())
}

func TestAntiDistillationAdminValidation(t *testing.T) {
	h, router := newAntiDistillationAdmin(t)
	w := antiDistillationRequest(router, http.MethodPut, antiDistillationSettingsPath, `{"mode":"monitor","block_threshold":85}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	before := storedAntiDistillationConfig(t, h)
	for _, tc := range []struct{ field, patch string }{
		{"mode", `{"mode":"observe"}`},
		{"block_status_code", `{"block_status_code":418}`},
		{"block_threshold", `{"block_threshold":201}`},
		{"allowed_ips", `{"allowed_ips":["198.51.100.2/33"]}`},
		{"shared_proxy_cidrs", `{"shared_proxy_cidrs":["example.invalid"]}`},
		{"near_duplicate_max_distance", `{"near_duplicate_max_distance":9}`},
		{"cache_eligible_min_tokens", `{"cache_eligible_min_tokens":0}`},
		{"block_action", `{"block_action":"bogus"}`},
		{"soft_refusal_min_repeat", `{"soft_refusal_min_repeat":0}`},
		{"soft_refusal_min_repeat", `{"soft_refusal_min_repeat":101}`},
		{"virtual_pipeline_mode", `{"virtual_pipeline_mode":"invalid"}`},
	} {
		t.Run(tc.field, func(t *testing.T) {
			general, err := json.Marshal(map[string]any{"anti_distillation_enabled": true, "anti_distillation_config": tc.patch})
			require.NoError(t, err)
			for _, req := range []struct{ path, body string }{
				{antiDistillationSettingsPath, tc.patch}, {"/api/admin/settings", string(general)},
			} {
				w := antiDistillationRequest(router, http.MethodPut, req.path, req.body)
				require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
				require.Contains(t, gjson.Get(w.Body.String(), "error").String(), tc.field)
				require.Equal(t, before, storedAntiDistillationConfig(t, h))
				require.Equal(t, before, proxy.CurrentAntiDistillationConfig())
			}
		})
	}
}

func TestAntiDistillationGeneralSettingsPartialMerge(t *testing.T) {
	h, router := newAntiDistillationAdmin(t)
	seed := `{"enabled":true,"mode":"block","block_threshold":113,"duplicate_min_count":7,"blocked_uas":[],
		"allowed_ips":["192.0.2.10","2001:db8::/32"],"allowed_api_keys":["17","dev"],"allowed_uas":["Local client"],
		"shared_proxy_cidrs":["203.0.113.0/24"],"near_duplicate_enabled":false}`
	w := antiDistillationRequest(router, http.MethodPut, antiDistillationSettingsPath, seed)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	want := storedAntiDistillationConfig(t, h)
	// The top-level toggle remains authoritative over any enabled field in the blob.
	w = antiDistillationRequest(router, http.MethodPut, "/api/admin/settings", `{"anti_distillation_config":"{\"mode\":\"monitor\",\"enabled\":false}"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	want.Mode = antidistill.ModeMonitor
	require.True(t, gjson.Get(w.Body.String(), "anti_distillation_enabled").Bool())
	require.JSONEq(t, antidistill.MarshalConfigJSON(want), gjson.Get(w.Body.String(), "anti_distillation_config").String())
	require.Equal(t, want, storedAntiDistillationConfig(t, h))
	require.Equal(t, want, proxy.CurrentAntiDistillationConfig())
}

func TestAntiDistillationConcurrentSettingsPatches(t *testing.T) {
	h, router := newAntiDistillationAdmin(t)
	patches := []struct{ path, body string }{
		{antiDistillationSettingsPath, `{"block_threshold":102}`},
		{antiDistillationSettingsPath, `{"shared_proxy_cidrs":[]}`},
		{"/api/admin/settings", `{"anti_distillation_config":"{\"allowed_api_keys\":[\"editing\"]}"}`},
		{antiDistillationSettingsPath, `{"near_duplicate_max_distance":0}`},
		{"/api/admin/settings", `{"anti_distillation_config":"{\"block_cooldown_seconds\":75}"}`},
	}
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, len(patches))
	for _, patch := range patches {
		go func() {
			<-start
			results <- antiDistillationRequest(router, http.MethodPut, patch.path, patch.body)
		}()
	}
	close(start)
	for range patches {
		w := <-results
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}
	cfg := storedAntiDistillationConfig(t, h)
	require.Equal(t, 102, cfg.BlockThreshold)
	require.Equal(t, []string{}, cfg.SharedProxyCIDRs)
	require.Equal(t, []string{"editing"}, cfg.AllowedAPIKeys)
	require.Zero(t, cfg.NearDuplicateMaxDistance)
	require.Equal(t, 75, cfg.BlockCooldownSeconds)
	require.Equal(t, cfg, proxy.CurrentAntiDistillationConfig())
}

func TestAntiDistillationGeneralSettingsReadsOneRevision(t *testing.T) {
	h, router := newAntiDistillationAdmin(t)
	disabled := antidistill.DefaultConfig()
	enabled := disabled
	enabled.Enabled, enabled.Mode, enabled.BlockThreshold = true, antidistill.ModeMonitor, 98
	disabledJSON, enabledJSON := antidistill.MarshalConfigJSON(disabled), antidistill.MarshalConfigJSON(enabled)
	require.NoError(t, h.db.UpdateAntiDistillationSettings(t.Context(), false, disabledJSON))

	// Alternate whole rows on an independent writer, as another instance can during deployment.
	ctx, cancel := context.WithCancel(t.Context())
	firstWrite := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		for revision := 0; ctx.Err() == nil; revision++ {
			on := revision%2 == 0
			raw := disabledJSON
			if on {
				raw = enabledJSON
			}
			err := h.db.UpdateAntiDistillationSettings(ctx, on, raw)
			if revision == 0 {
				close(firstWrite)
			}
			if err != nil && ctx.Err() == nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	defer func() {
		cancel()
		require.NoError(t, <-done)
	}()
	<-firstWrite
	for i := 0; i < 24; i++ {
		w := antiDistillationRequest(router, http.MethodGet, "/api/admin/settings", "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		want := disabledJSON
		if gjson.Get(w.Body.String(), "anti_distillation_enabled").Bool() {
			want = enabledJSON
		}
		require.JSONEq(t, want, gjson.Get(w.Body.String(), "anti_distillation_config").String())
	}
}

func TestAntiDistillationReleaseQuarantines(t *testing.T) {
	h, router := newAntiDistillationAdmin(t)
	w := antiDistillationRequest(router, http.MethodPut, antiDistillationSettingsPath, `{"enabled":true,"mode":"block","blocked_uas":["quarantine-test"]}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	// Exercise the registered release route against an actual proxy quarantine.
	proxyRoutes := gin.New()
	proxyRoutes.POST("/v1/chat/completions", proxy.NewHandler(h.store, h.db, nil, nil).ChatCompletions)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-5.5","messages":[{"role":"user","content":"Hello"}]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "quarantine-test")
	w = httptest.NewRecorder()
	proxyRoutes.ServeHTTP(w, req)
	require.Equal(t, http.StatusTooManyRequests, w.Code, w.Body.String())
	before := proxy.AntiDistillationStats()
	require.Len(t, before.ActiveQuarantines, 1)
	require.Positive(t, before.TotalChecked)
	require.NotEmpty(t, before.RecentEvents)

	w = antiDistillationRequest(router, http.MethodPost, "/api/admin/anti-distillation/release-quarantines", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.True(t, gjson.Get(w.Body.String(), "ok").Bool())
	require.Equal(t, before.TotalChecked, gjson.Get(w.Body.String(), "stats.total_checked").Int())
	require.Equal(t, "[]", gjson.Get(w.Body.String(), "stats.active_quarantines").Raw)
	require.Equal(t, "[]", gjson.Get(w.Body.String(), "stats.active_prompt_quarantines").Raw)
	after := proxy.AntiDistillationStats()
	require.Empty(t, after.ActiveQuarantines)
	require.Equal(t, before.TotalChecked, after.TotalChecked)
	require.Equal(t, before.TotalBlocked, after.TotalBlocked)
	require.Equal(t, before.RecentEvents, after.RecentEvents)

	w = antiDistillationRequest(router, http.MethodPost, "/api/admin/anti-distillation/reset", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.True(t, gjson.Get(w.Body.String(), "ok").Bool())
	require.Zero(t, proxy.AntiDistillationStats().TotalChecked)
	require.Empty(t, proxy.AntiDistillationStats().RecentEvents)
}

func TestAntiDistillationGatewayUserKeyPatch(t *testing.T) {
	h, router := newAntiDistillationAdmin(t)
	put := func(body string, status int) {
		w := antiDistillationRequest(router, http.MethodPut, antiDistillationSettingsPath, body)
		require.Equal(t, status, w.Code, w.Body.String())
	}
	put(`{"gateway_user_key_ids":["17","3"]}`, http.StatusOK)
	put(`{"block_threshold":70}`, http.StatusOK)
	put(`{"gateway_user_key_ids":["name"]}`, http.StatusBadRequest)
	require.Equal(t, []string{"17", "3"}, storedAntiDistillationConfig(t, h).GatewayUserKeyIDs)
	require.Equal(t, storedAntiDistillationConfig(t, h).GatewayUserKeyIDs, proxy.CurrentAntiDistillationConfig().GatewayUserKeyIDs)
	put(`{"gateway_user_key_ids":[]}`, http.StatusOK)
	require.Empty(t, storedAntiDistillationConfig(t, h).GatewayUserKeyIDs)
	require.Empty(t, proxy.CurrentAntiDistillationConfig().GatewayUserKeyIDs)
}

func TestAntiDistillationPipelineRetentionAndReviewAPI(t *testing.T) {
	h, router := newAntiDistillationAdmin(t)
	c := antidistill.DefaultConfig()
	c.PipelineScoring.MinSamples = 50
	c.PipelineScoring.BurstPerMinute = 100
	require.NoError(t, h.db.UpdateAntiDistillationSettings(t.Context(), false, antidistill.MarshalConfigJSON(c)))
	put := func(p antidistill.PipelineScoringConfig, status int) {
		b, err := json.Marshal(map[string]any{"pipeline_scoring": p})
		require.NoError(t, err)
		w := antiDistillationRequest(router, http.MethodPut, antiDistillationSettingsPath, string(b))
		require.Equal(t, status, w.Code, w.Body.String())
	}
	w := antiDistillationRequest(router, http.MethodPut, antiDistillationSettingsPath, `{"block_threshold":75}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, c.PipelineScoring, storedAntiDistillationConfig(t, h).PipelineScoring)
	require.True(t, gjson.Get(w.Body.String(), "stats.policy_review.evaluated").Exists())
	require.Zero(t, gjson.Get(w.Body.String(), "stats.policy_review.evaluated").Int())
	general := func(raw string, status int) {
		body, err := json.Marshal(map[string]string{"anti_distillation_config": raw})
		require.NoError(t, err)
		w := antiDistillationRequest(router, http.MethodPut, "/api/admin/settings", string(body))
		require.Equal(t, status, w.Code, w.Body.String())
	}
	general(`{"mode":"monitor"}`, http.StatusOK)
	general(`{"pipeline_scoring":{"min_samples":33}}`, http.StatusBadRequest)
	require.Equal(t, c.PipelineScoring, storedAntiDistillationConfig(t, h).PipelineScoring)
	p := c.PipelineScoring
	p.MinSamples = 33
	put(p, http.StatusBadRequest)
	require.Equal(t, c.PipelineScoring, storedAntiDistillationConfig(t, h).PipelineScoring)
	p.MinSamples = 32
	put(p, http.StatusOK)
	p.BurstPerMinute = 33
	put(p, http.StatusBadRequest)
	p.BurstPerMinute = 32
	put(p, http.StatusOK)
	require.Equal(t, p, storedAntiDistillationConfig(t, h).PipelineScoring)
	require.False(t, storedAntiDistillationConfig(t, h).Enabled)
}

func TestAntiDistillationRuleEditsAreAtomic(t *testing.T) {
	h, router := newAntiDistillationAdmin(t)
	put := func(s string, status int) {
		w := antiDistillationRequest(router, http.MethodPut, antiDistillationSettingsPath, s)
		require.Equal(t, status, w.Code, w.Body.String())
	}
	put(`{"block_threshold":75,"behavior_monitor_key_ids":["23","3","23"],"base_rules":{"stateless_burst_scraping":{"weight":51}}}`, http.StatusOK)
	saved := storedAntiDistillationConfig(t, h)
	require.Equal(t, antidistill.BaseRule{Weight: 51, Mode: antidistill.RuleAssist}, saved.BaseRules["stateless_burst_scraping"])
	require.Equal(t, []string{"23", "3"}, saved.BehaviorMonitorKeyIDs)
	put(`{"base_rules":{"stateless_burst_scraping":{"mode":"request"},"high_output_input_asymmetry":{"mode":"observe"}}}`, http.StatusOK)
	next := storedAntiDistillationConfig(t, h)
	require.Equal(t, antidistill.BaseRule{Weight: 51, Mode: antidistill.RuleRequest}, next.BaseRules["stateless_burst_scraping"])
	require.Equal(t, antidistill.RuleObserve, next.BaseRules["high_output_input_asymmetry"].Mode)
	require.Equal(t, 75, next.BlockThreshold)
	require.Equal(t, saved.PipelineScoring, next.PipelineScoring)
	require.Equal(t, antidistill.RuleOff, next.BaseRules["distillation_prompt_marker"].Mode)
	for _, bad := range []string{
		`{"base_rules":{"made_up":{"mode":"off","weight":45}}}`,
		`{"base_rules":{"virtual_pipeline_scraping":{"weight":1}}}`,
		`{"base_rules":{"stateless_burst_scraping":{"mode":"force"}}}`,
		`{"block_threshold":111,"base_rules":{"stateless_burst_scraping":{"weight":201}}}`,
		`{"base_rules":{"stateless_burst_scraping":{"weight":0}}}`,
		`{"behavior_monitor_key_ids":["-1"]}`, `{"behavior_monitor_key_ids":["01"]}`,
	} {
		put(bad, http.StatusBadRequest)
		require.Equal(t, next, storedAntiDistillationConfig(t, h))
	}
	require.Equal(t, next.BaseRules, proxy.CurrentAntiDistillationConfig().BaseRules)
	put(`{"behavior_monitor_key_ids":[]}`, http.StatusOK)
	require.Empty(t, storedAntiDistillationConfig(t, h).BehaviorMonitorKeyIDs)
}
