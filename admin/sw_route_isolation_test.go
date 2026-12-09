package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSWIsolationLegacyAccountResponseShowsNativeDisabled(t *testing.T) {
	h, _, id := siwcAccountRowsFixture(t)
	row, err := h.db.GetAccountByID(t.Context(), id)
	require.NoError(t, err)
	delete(row.Credentials, auth.CodexNativeEnabledCredentialKey)
	response := h.buildAccountResponse(row, h.store.FindByID(id), nil, nil, nil, true)
	require.NotNil(t, response.CodexNativeEnabled)
	require.False(t, *response.CodexNativeEnabled)
	_, materialized := row.Credentials[auth.CodexNativeEnabledCredentialKey]
	require.False(t, materialized, "displaying the effective default cannot mutate stored credentials")
}

func TestSWIsolationIntelligenceWithoutRouteDoesNotInfer(t *testing.T) {
	h, _, _ := siwcAccountRowsFixture(t)
	h.imageProxy = proxy.NewHandler(h.store, h.db, nil, nil)
	var searches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		searches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"full_name":"test/repo","html_url":"https://example.test/repo","description":"defensive research"}]}`))
	}))
	defer server.Close()
	previous := githubPromptSearchBaseURL
	githubPromptSearchBaseURL = server.URL
	t.Cleanup(func() { githubPromptSearchBaseURL = previous })
	cfg := promptfilter.DefaultAdvancedConfig().Intelligence
	cfg.Enabled, cfg.ModelEnabled, cfg.MaxSearchResults = true, true, 1
	run, err := h.runPromptIntelligence(t.Context(), cfg)
	require.NoError(t, err)
	require.Positive(t, searches.Load())
	require.Len(t, run.Sources, 1)
	require.Zero(t, run.ModelCalls)
	require.Contains(t, run.Errors, "请明确选择模型请求路径")
	_, _, err = h.callPromptIntelligenceAI(t.Context(), promptIntelligenceAIAnalysisRequest{Provider: promptIntelligenceAIProviderPool, Model: "gpt-6-astra"}, promptfilter.ReviewConfig{}, "system", "input")
	require.ErrorContains(t, err, "请明确选择模型请求路径")
}

func TestSWIsolationQuotaProbeMatrix(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		for _, grant := range []bool{false, true} {
			for _, status := range []int{200, 401, 403, 429, 500} {
				t.Run(fmt.Sprintf("legacy=%t/grant=%t/status=%d", legacy, grant, status), func(t *testing.T) {
					h, _, id := siwcAccountRowsFixture(t)
					a := h.store.FindByID(id)
					a.AccessToken = "audit-native-for-quota"
					a.SIWCGranted = grant
					if legacy {
						a.CodexNative = nil
					}
					a.MarkSubscriptionExpiryProbed(time.Now())
					var quota, model atomic.Int32
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						quota.Add(1)
						if r.Method != http.MethodGet || r.URL.Path != "/backend-api/wham/usage" {
							model.Add(1)
						}
						if r.Header.Get("Authorization") != "Bearer audit-native-for-quota" {
							t.Errorf("wrong credential family")
						}
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(status)
						fmt.Fprint(w, `{"plan_type":"pro","rate_limit":{"allowed":true,"primary_window":{"used_percent":1,"limit_window_seconds":18000,"reset_after_seconds":1800}}}`)
					}))
					t.Cleanup(server.Close)
					t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL + "/backend-api/wham/usage"))
					h.executeUsageProbe = func(context.Context, *auth.Account, []byte, string, string, string, *proxy.DeviceProfileConfig, http.Header, ...bool) (*http.Response, error) {
						model.Add(1)
						return nil, fmt.Errorf("unexpected inference")
					}
					h.store.SetUsageProbeResponsesFallbackEnabled(true)
					require.False(t, h.store.UsageProbeResponsesFallbackEnabled())
					_ = h.ProbeUsageSnapshot(t.Context(), a)
					h.probeImportedAccountUsage(t.Context(), a.ID(), "deep-audit")
					require.GreaterOrEqual(t, quota.Load(), int32(1))
					require.Zero(t, model.Load())
					t.Logf("quota_gets=%d inference_calls=%d", quota.Load(), model.Load())
				})
			}
		}
	}
}

func TestSWTestAndMaintenanceSendOnlyConfiguredUserText(t *testing.T) {
	h, _, id := siwcAccountRowsFixture(t)
	account := h.store.FindByID(id)
	const content = "Send the configured verification input."
	h.store.SetTestContent(content)
	ctx, err := proxy.WithCodexTestMode(t.Context(), "siwc")
	require.NoError(t, err)
	model, err := h.connectionTestModelForAccount(ctx, account, "")
	require.NoError(t, err)
	check := func(payload []byte) {
		require.False(t, gjson.GetBytes(payload, "instructions").Exists())
		items := gjson.GetBytes(payload, "input").Array()
		require.Len(t, items, 1)
		require.Equal(t, "user", items[0].Get("role").Str)
		require.Equal(t, content, items[0].Get("content.0.text").Str)
	}
	payload, err := h.buildAccountConnectionTestPayload(ctx, account, model, auth.ClaudeSecurityConfig{})
	require.NoError(t, err)
	check(payload)

	captured := errors.New("captured probe request")
	h.executeSIWCTest = func(_ context.Context, _ *auth.Account, body []byte, _ string) (*http.Response, error) {
		check(body)
		return nil, captured
	}
	outcome, detail := h.probeAccountModel(t.Context(), account, model)
	require.Equal(t, modelProbeError, outcome)
	require.Equal(t, captured.Error(), detail)
	h.executeUsageProbe = func(_ context.Context, _ *auth.Account, body []byte, _, _, _ string, _ *proxy.DeviceProfileConfig, _ http.Header, _ ...bool) (*http.Response, error) {
		check(body)
		return nil, captured
	}
	require.ErrorIs(t, h.probeUsageViaResponses(t.Context(), account), captured)
}

func TestSWIsolationModelAvailabilityProbeRoutes(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		for _, mismatch := range []bool{false, true} {
			t.Run(fmt.Sprintf("legacy=%t/model_mismatch=%t", legacy, mismatch), func(t *testing.T) {
				t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
				oldResin, oldSettings := proxy.GetResinConfig(), proxy.CurrentRuntimeSettings()
				t.Cleanup(func() { proxy.SetResinConfig(oldResin); proxy.ApplyRuntimeSettings(oldSettings) })
				settings := proxy.DefaultRuntimeSettings()
				settings.CodexForceWebsocket = false
				proxy.ApplyRuntimeSettings(settings)
				var native atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					native.Add(1)
					require.Equal(t, http.MethodPost, r.Method)
					require.Contains(t, r.URL.Path, "/chatgpt.com/backend-api/codex/responses")
					require.Equal(t, "Bearer audit-native-model-probe", r.Header.Get("Authorization"))
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprint(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"OK\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_audit\",\"status\":\"completed\"}}\n\n")
				}))
				t.Cleanup(server.Close)
				proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: server.URL, PlatformName: "sw-deep-audit"})
				store := auth.NewStore(nil, nil, &database.SystemSettings{TestModel: "gpt-5.5"})
				t.Cleanup(store.Stop)
				off := false
				a := &auth.Account{DBID: 7, AccountID: "audit-native-model-probe-account", AccessToken: "audit-native-model-probe", UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, CodexNative: &off, Status: auth.StatusReady}
				if legacy {
					a.CodexNative = nil
				}
				if mismatch {
					a.SIWCGranted = true
					a.SIWCModels = []string{"other-model"}
				}
				a.MarkSubscriptionExpiryProbed(time.Now())
				store.AddAccount(a)
				h := &Handler{store: store}
				outcome, detail := h.probeAccountModel(t.Context(), a, "gpt-5.5")
				require.Equal(t, modelProbeError, outcome, detail)
				require.Zero(t, native.Load())
				t.Logf("actual_model_probe native_http_requests=%d outcome=%s", native.Load(), outcome)
			})
		}
	}
}

func TestSWIsolationAsyncMaintenanceEntryPoints(t *testing.T) {
	for _, status := range []int{200, 401, 429, 500} {
		for _, entryName := range []string{"rate_limit_immediate", "ws_1008_auth_verify", "force_batch"} {
			t.Run(fmt.Sprintf("%d/%s", status, entryName), func(t *testing.T) {
				h, _, id := siwcAccountRowsFixture(t)
				a := h.store.FindByID(id)
				a.AccessToken = "audit-native-quota-only"
				a.MarkSubscriptionExpiryProbed(time.Now())
				var reads, inference atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					reads.Add(1)
					if r.Method != http.MethodGet || r.URL.Path != "/backend-api/wham/usage" {
						inference.Add(1)
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					fmt.Fprint(w, `{"plan_type":"pro","rate_limit":{"allowed":true,"primary_window":{"used_percent":1,"limit_window_seconds":18000,"reset_after_seconds":1800}}}`)
				}))
				t.Cleanup(server.Close)
				t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL + "/backend-api/wham/usage"))
				h.executeUsageProbe = func(context.Context, *auth.Account, []byte, string, string, string, *proxy.DeviceProfileConfig, http.Header, ...bool) (*http.Response, error) {
					inference.Add(1)
					return nil, fmt.Errorf("unexpected inference")
				}
				h.store.SetUsageProbeFunc(h.ProbeUsageSnapshot)
				h.store.SetUsageProbeResponsesFallbackEnabled(true)
				for _, entry := range []struct {
					name string
					run  func()
				}{
					{"rate_limit_immediate", func() { h.store.TriggerUsageProbeForAccountAsync(a) }},
					{"ws_1008_auth_verify", func() { h.store.VerifyAccountAuthAsync(a) }},
					{"force_batch", h.store.TriggerUsageProbeForceAsync},
				} {
					if entry.name != entryName {
						continue
					}
					before := reads.Load()
					entry.run()
					require.True(t, h.db.DrainBackgroundTasks(5*time.Second))
					require.Greater(t, reads.Load(), before, entry.name)
					require.Zero(t, inference.Load(), entry.name)
					t.Logf("entry=%s quota_gets=%d inference_calls=%d", entry.name, reads.Load()-before, inference.Load())
				}
			})
		}
	}
}
