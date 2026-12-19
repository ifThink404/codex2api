package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestModelProxySettingsRoundTrip(t *testing.T) {
	previous := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previous) })
	db := newTestAdminDB(t)
	memory := cache.NewMemory(4)
	defer memory.Close()
	settings := defaultBootstrapSettings()
	require.False(t, settings.ModelProxyDisabled)
	require.NoError(t, db.UpdateSystemSettings(t.Context(), settings))
	proxy.ApplyRuntimeSettingsFromSystem(settings)
	store := auth.NewStore(db, memory, settings)
	defer store.Stop()
	handler := NewHandler(store, db, memory, proxy.NewRateLimiter(settings.GlobalRPM), "synthetic-admin")
	for _, step := range []struct {
		patch   string
		enabled bool
		status  int
	}{
		{"", true, 200},
		{`{"model_proxy_enabled":false}`, false, 200},
		{"", false, 200},
		{`{"site_name":"model-proxy-test"}`, false, 200},
		{`{"model_proxy_enabled":null}`, false, 200},
		{`{"model_proxy_enabled":"true"}`, false, 400},
		{`{"model_proxy_enabled":true}`, true, 200},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		if step.patch == "" {
			c.Request = httptest.NewRequest(http.MethodGet, "/api/admin/settings", nil)
			handler.GetSettings(c)
		} else {
			c.Request = httptest.NewRequest(http.MethodPut, "/api/admin/settings", strings.NewReader(step.patch))
			c.Request.Header.Set("Content-Type", "application/json")
			handler.UpdateSettings(c)
		}
		require.Equal(t, step.status, w.Code, w.Body.String())
		if step.status == 200 {
			var body map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			require.Equal(t, step.enabled, body["model_proxy_enabled"])
		}
		require.Equal(t, step.enabled, store.ModelProxyEnabled())
		require.Equal(t, !step.enabled, proxy.CurrentRuntimeSettings().ModelProxyDisabled)
		saved, err := db.GetSystemSettings(t.Context())
		require.NoError(t, err)
		require.Equal(t, !step.enabled, saved.ModelProxyDisabled)
		require.Equal(t, settings.ProxyPoolEnabled, saved.ProxyPoolEnabled)
	}
}
