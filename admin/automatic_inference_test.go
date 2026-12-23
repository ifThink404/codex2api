package admin

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestAutomaticMaintenanceNeverInvokesNativeModel(t *testing.T) {
	for _, status := range []int{200, 401, 429, 500} {
		for _, lazy := range []bool{false, true} {
			t.Run(fmt.Sprintf("status_%d_lazy_%t", status, lazy), func(t *testing.T) {
				var quota, inference atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					quota.Add(1)
					require.Equal(t, http.MethodGet, r.Method)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					fmt.Fprint(w, `{"plan_type":"plus","rate_limit":{"allowed":false,"primary_window":{"used_percent":100,"limit_window_seconds":18000,"reset_after_seconds":1800}}}`)
				}))
				t.Cleanup(server.Close)
				t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL))
				store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, LazyMode: lazy, IgnoreUsageLimitStatus: true, UsageProbeResponsesFallbackEnabled: true})
				t.Cleanup(store.Stop)
				store.SetUsageProbeResponsesFallbackEnabled(true)
				require.False(t, store.UsageProbeResponsesFallbackEnabled(), "legacy enable cannot re-enable inference")
				a := &auth.Account{DBID: 1, AccessToken: "native-test-at", Status: auth.StatusReady, PlanType: "plus"}
				a.MarkSubscriptionExpiryProbed(time.Now())
				store.AddAccount(a)
				store.MarkPremium5hRateLimited(a, time.Now().Add(time.Hour))
				h := &Handler{store: store, executeUsageProbe: func(context.Context, *auth.Account, []byte, string, string, string, *proxy.DeviceProfileConfig, http.Header, ...bool) (*http.Response, error) {
					inference.Add(1)
					return nil, fmt.Errorf("unexpected native model probe")
				}}
				_ = h.ProbeUsageSnapshot(t.Context(), a)
				h.probeImportedAccountUsage(t.Context(), a.ID(), "import")
				_ = h.syncSingleAccountPlanOnReset(t.Context(), a)
				require.EqualValues(t, 3, quota.Load())
				require.True(t, a.HasActiveCooldown(), "quota lookup cannot invent a real Responses recovery")
				require.ErrorIs(t, h.probeUsageViaResponses(t.Context(), a), errAutomaticInferenceDisabled)
				require.ErrorIs(t, h.activate5hWindowRequest(t.Context(), a), errAutomaticInferenceDisabled)
				a.CodexAuthMode, a.AgentRuntimeID, a.AgentPrivateKey = auth.CodexAuthModeAgentIdentity, "agent", "unused-key"
				require.ErrorIs(t, h.ProbeUsageSnapshot(t.Context(), a), errAutomaticInferenceDisabled)
				require.EqualValues(t, 3, quota.Load(), "Agent Identity cannot use quota or generation fallback")
				require.Zero(t, inference.Load())
			})
		}
	}
}

func TestAutomaticSingleAndBatchImportDoNotInvokeNativeModel(t *testing.T) {
	for _, count := range []int{1, 3} {
		t.Run(fmt.Sprintf("accounts_%d", count), func(t *testing.T) {
			db := newTestAdminDB(t)
			off := false
			require.NoError(t, db.SaveInviteGuideConfig(t.Context(), database.InviteGuideConfig{Enabled: &off}))
			var quota, inference atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				quota.Add(1)
				require.Equal(t, http.MethodGet, r.Method)
				http.Error(w, `{"error":"quota lookup unavailable"}`, 500)
			}))
			t.Cleanup(server.Close)
			t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL))
			store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2, UsageProbeResponsesFallbackEnabled: true})
			t.Cleanup(store.Stop)
			h := &Handler{db: db, store: store, executeUsageProbe: func(context.Context, *auth.Account, []byte, string, string, string, *proxy.DeviceProfileConfig, http.Header, ...bool) (*http.Response, error) {
				inference.Add(1)
				return nil, fmt.Errorf("import must not run native inference")
			}}
			var body bytes.Buffer
			writer := multipart.NewWriter(&body)
			require.NoError(t, writer.WriteField("format", "json"))
			for i := 0; i < count; i++ {
				part, err := writer.CreateFormFile("file", fmt.Sprintf("account-%d.json", i))
				require.NoError(t, err)
				fmt.Fprintf(part, `{"access_token":"native-import-at-%d"}`, i)
			}
			require.NoError(t, writer.Close())
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/api/admin/accounts/import", &body)
			c.Request.Header.Set("Content-Type", writer.FormDataContentType())
			h.ImportAccounts(c)
			require.Equal(t, 200, w.Code, w.Body.String())
			require.True(t, db.DrainBackgroundTasks(5*time.Second))
			require.EqualValues(t, count, quota.Load(), "every imported account is sampled without a model request")
			require.Zero(t, inference.Load())
		})
	}
}

func TestManualNativeTestsRemainAvailableWithAutomaticProbesDisabled(t *testing.T) {
	for _, bps := range []bool{false, true} {
		t.Run(fmt.Sprintf("bps_%t", bps), func(t *testing.T) {
			t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
			oldResin, oldSettings := proxy.GetResinConfig(), proxy.CurrentRuntimeSettings()
			t.Cleanup(func() {
				proxy.SetResinConfig(oldResin)
				proxy.ApplyRuntimeSettings(oldSettings)
			})
			settings := proxy.DefaultRuntimeSettings()
			settings.CodexForceWebsocket = false
			proxy.ApplyRuntimeSettings(settings)
			var modelCalls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprint(w, `{"plan_type":"plus","rate_limit":{"allowed":true,"primary_window":{"used_percent":0,"limit_window_seconds":18000,"reset_after_seconds":1800}}}`)
					return
				}
				if r.Method != http.MethodPost {
					t.Errorf("unexpected request method: %s", r.Method)
					http.Error(w, "unexpected request method", http.StatusMethodNotAllowed)
					return
				}
				modelCalls.Add(1)
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"OK\"}\n\n")
				fmt.Fprint(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_manual_probe\",\"model\":\"gpt-5.5\",\"status\":\"completed\",\"usage\":{\"input_tokens\":10,\"output_tokens\":2}}}\n\n")
			}))
			t.Cleanup(upstream.Close)
			proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: upstream.URL, PlatformName: "manual-maintenance-boundary"})
			t.Cleanup(proxy.SetWhamUsageURLForTest(upstream.URL + "/backend-api/wham/usage"))
			store := auth.NewStore(nil, nil, &database.SystemSettings{TestModel: "gpt-5.5", UsageProbeResponsesFallbackEnabled: true})
			t.Cleanup(store.Stop)
			a := &auth.Account{DBID: 7, AccessToken: "native-manual-test-at", AccountID: "manual-test-account", Status: auth.StatusReady, PlanType: "plus", CodexBPS: bps}
			a.MarkSubscriptionExpiryProbed(time.Now())
			store.AddAccount(a)
			h := &Handler{store: store}
			require.NoError(t, h.ProbeUsageSnapshot(t.Context(), a))
			require.NoError(t, h.syncSingleAccountPlanOnReset(t.Context(), a))
			require.Zero(t, modelCalls.Load(), "maintenance must remain quota-only")

			status, message := h.runSingleBatchTest(t.Context(), a)
			require.Equal(t, "success", status, message)
			require.EqualValues(t, 1, modelCalls.Load())
			status, message = h.runRecycleBinSingleTest(t.Context(), a)
			require.Equal(t, "success", status, message)
			require.EqualValues(t, 2, modelCalls.Load())
			status, message = h.probeAccountModel(t.Context(), a, "gpt-5.5")
			require.Equal(t, modelProbeAvailable, status, message)
			require.EqualValues(t, 3, modelCalls.Load())

			require.NoError(t, h.ProbeUsageSnapshot(t.Context(), a))
			require.EqualValues(t, 3, modelCalls.Load(), "manual tests cannot re-enable automatic inference")
			require.False(t, store.UsageProbeResponsesFallbackEnabled())
		})
	}
}
