package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScheduledIntelligenceNeverInvokesModel(t *testing.T) {
	for _, route := range []string{"", "native", "bps", "siwc"} {
		name := route
		if name == "" {
			name = "unset"
		}
		t.Run(name, func(t *testing.T) { checkIntelligenceManualPolicy(t, route, false) })
	}
}

func TestManualIntelligenceStillInvokesSelectedModel(t *testing.T) {
	checkIntelligenceManualPolicy(t, "native", true)
}

func checkIntelligenceManualPolicy(t *testing.T, route string, manual bool) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
	previousSettings, previousResin := proxy.CurrentRuntimeSettings(), proxy.GetResinConfig()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previousSettings); proxy.SetResinConfig(previousResin) })
	settings := proxy.DefaultRuntimeSettings()
	settings.CodexForceWebsocket = false
	proxy.ApplyRuntimeSettings(settings)
	db := newTestAdminDB(t)
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2, MaxRetries: 0})
	t.Cleanup(store.Stop)
	store.AddAccount(&auth.Account{DBID: 971118, AccountID: "11111111-1111-4111-8111-111111111111", AccessToken: "synthetic-audit-native", Status: auth.StatusReady, PlanType: "pro"})
	h := &Handler{db: db, store: store, imageProxy: proxy.NewHandler(store, db, nil, nil)}
	var nativeCalls, searchCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "backend-api/codex/responses") {
			nativeCalls.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_audit_local\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"[]\"}]}],\"usage\":{\"input_tokens\":1,\"output_tokens\":1,\"total_tokens\":2}}}\n\n")
			return
		}
		searchCalls.Add(1)
		fmt.Fprint(w, `{"items":[{"full_name":"audit/repository","html_url":"https://example.test/repository","description":"defensive research"}]}`)
	}))
	t.Cleanup(server.Close)
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: server.URL, PlatformName: "native-audit"})
	previousSearch := githubPromptSearchBaseURL
	githubPromptSearchBaseURL = server.URL
	t.Cleanup(func() { githubPromptSearchBaseURL = previousSearch })
	cfg := promptfilter.DefaultAdvancedConfig().Intelligence
	cfg.Enabled, cfg.ModelEnabled, cfg.MaxSearchResults, cfg.Model = true, true, 1, "gpt-6-astra"
	cfg.ModelRoute = route
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var run *promptIntelligenceRun
	var err error
	if manual {
		run, err = h.runPromptIntelligence(proxy.WithManualModelRequest(ctx), cfg)
	} else {
		// Even an inherited administrative context cannot make a scheduled
		// run consume a model; the scheduled entry strips that option.
		run, err = h.runScheduledPromptIntelligence(proxy.WithManualModelRequest(ctx), cfg)
	}
	require.NoError(t, err)
	require.Positive(t, searchCalls.Load())
	if manual {
		assert.Equal(t, 1, run.ModelCalls)
		assert.EqualValues(t, 1, nativeCalls.Load())
	} else {
		assert.Zero(t, run.ModelCalls)
		assert.Zero(t, nativeCalls.Load())
	}
	t.Logf("manual=%t searches=%d model_attempts=%d native_http_requests=%d errors=%v", manual, searchCalls.Load(), run.ModelCalls, nativeCalls.Load(), run.Errors)
}

func TestNativeMaintenanceNeverInvokesModel(t *testing.T) {
	for _, status := range []int{200, 401, 429, 500} {
		for _, entry := range []string{"after_token_refresh", "rate_limit_immediate", "ws_1008_auth_verify", "force_batch", "auto_activate_5h"} {
			t.Run(fmt.Sprintf("status=%d/%s", status, entry), func(t *testing.T) {
				db := newTestAdminDB(t)
				store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2})
				t.Cleanup(store.Stop)
				id, err := db.InsertAccountWithCredentials(t.Context(), "native-audit", map[string]interface{}{"access_token": "synthetic-native-token", "account_id": "11111111-1111-4111-8111-111111111111", "codex_native_enabled": true, "siwc_enabled": false}, "")
				require.NoError(t, err)
				require.NoError(t, store.LoadAccountByID(t.Context(), id))
				a := store.FindByID(id)
				require.NotNil(t, a)
				require.False(t, a.IsSIWC())
				a.MarkSubscriptionExpiryProbed(time.Now())
				a.SetUsageSnapshot5hAt(80, time.Now().Add(-time.Minute), time.Now().Add(-2*time.Hour))
				var quota, inference atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodGet && r.URL.Path == "/backend-api/wham/usage" {
						quota.Add(1)
					} else {
						inference.Add(1)
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					fmt.Fprint(w, `{"plan_type":"pro","rate_limit":{"allowed":true,"primary_window":{"used_percent":1,"limit_window_seconds":18000,"reset_after_seconds":1800}}}`)
				}))
				t.Cleanup(server.Close)
				t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL + "/backend-api/wham/usage"))
				h := &Handler{db: db, store: store,
					refreshAccount: func(context.Context, int64) error { return nil },
					executeUsageProbe: func(context.Context, *auth.Account, []byte, string, string, string, *proxy.DeviceProfileConfig, http.Header, ...bool) (*http.Response, error) {
						inference.Add(1)
						return nil, fmt.Errorf("unexpected inference")
					},
					activate5hWindow: func(context.Context, *auth.Account) error { inference.Add(1); return nil },
				}
				store.SetUsageProbeFunc(h.ProbeUsageSnapshot)
				store.SetUsageProbeResponsesFallbackEnabled(true)
				switch entry {
				case "after_token_refresh":
					_ = h.refreshAccountByID(t.Context(), id)
				case "rate_limit_immediate":
					store.TriggerUsageProbeForAccountAsync(a)
				case "ws_1008_auth_verify":
					store.VerifyAccountAuthAsync(a)
				case "force_batch":
					store.TriggerUsageProbeForceAsync()
				case "auto_activate_5h":
					settings, err := db.GetSystemSettings(t.Context())
					require.NoError(t, err)
					if settings == nil {
						settings = &database.SystemSettings{MaxConcurrency: 2}
					}
					settings.AutoActivate5hWindowEnabled = true
					require.NoError(t, db.UpdateSystemSettings(t.Context(), settings))
					h.runAutoActivate5hScan(t.Context(), time.Now())
				}
				require.True(t, db.DrainBackgroundTasks(5*time.Second))
				if entry != "auto_activate_5h" {
					assert.Positive(t, quota.Load())
				}
				assert.Zero(t, inference.Load())
				t.Logf("native_mode entry=%s status=%d quota_queries=%d model_requests=%d", entry, status, quota.Load(), inference.Load())
			})
		}
	}
}
