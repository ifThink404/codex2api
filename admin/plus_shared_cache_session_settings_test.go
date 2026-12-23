package admin

import (
	"context"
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

func TestPlusSharedCacheSessionSettingsHotToggleAndPersistence(t *testing.T) {
	gin.SetMode(gin.TestMode)
	previousRuntime := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previousRuntime) })

	require.False(t, proxy.DefaultRuntimeSettings().PlusSharedCacheSessionEnabled)

	db := newTestAdminDB(t)
	tc := cache.NewMemory(4)
	t.Cleanup(func() { _ = tc.Close() })
	settings := defaultBootstrapSettings()
	require.NoError(t, db.UpdateSystemSettings(context.Background(), settings))
	store := auth.NewStore(db, tc, settings)
	t.Cleanup(store.Stop)
	proxy.ApplyRuntimeSettingsFromSystem(settings)
	require.False(t, proxy.CurrentRuntimeSettings().PlusSharedCacheSessionEnabled)

	handler := NewHandler(store, db, tc, proxy.NewRateLimiter(settings.GlobalRPM), "admin-secret")

	get := func() map[string]any {
		t.Helper()
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		ctx.Request = httptest.NewRequest(http.MethodGet, "/api/admin/settings", nil)
		handler.GetSettings(ctx)
		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
		var out map[string]any
		require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &out))
		return out
	}
	update := func(body string) map[string]any {
		t.Helper()
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		ctx.Request = httptest.NewRequest(http.MethodPut, "/api/admin/settings", strings.NewReader(body))
		ctx.Request.Header.Set("Content-Type", "application/json")
		handler.UpdateSettings(ctx)
		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
		var out map[string]any
		require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &out))
		return out
	}

	require.Equal(t, false, get()["plus_shared_cache_session_enabled"])

	resp := update(`{"plus_shared_cache_session_enabled":true}`)
	require.Equal(t, true, resp["plus_shared_cache_session_enabled"])
	require.True(t, proxy.CurrentRuntimeSettings().PlusSharedCacheSessionEnabled)
	persisted, err := db.GetSystemSettings(context.Background())
	require.NoError(t, err)
	require.True(t, persisted.PlusSharedCacheSessionEnabled)
	require.Equal(t, true, get()["plus_shared_cache_session_enabled"])

	// Unrelated partial update with a stale local runtime snapshot must preserve DB state.
	proxy.UpdateRuntimeSettings(func(s proxy.RuntimeSettings) proxy.RuntimeSettings {
		s.PlusSharedCacheSessionEnabled = false
		return s
	})
	update(`{"site_name":"Codex2API Test"}`)
	persisted, err = db.GetSystemSettings(context.Background())
	require.NoError(t, err)
	require.True(t, persisted.PlusSharedCacheSessionEnabled)

	// Export includes the portable flag and import round-trips it.
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/api/admin/settings/export", nil)
	handler.ExportSettings(ctx)
	require.Equal(t, http.StatusOK, recorder.Code)
	var backup struct {
		Settings map[string]json.RawMessage `json:"settings"`
	}
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &backup))
	require.Equal(t, `true`, string(backup.Settings["plus_shared_cache_session_enabled"]))

	// Hot rollback without restart.
	resp = update(`{"plus_shared_cache_session_enabled":false}`)
	require.Equal(t, false, resp["plus_shared_cache_session_enabled"])
	require.False(t, proxy.CurrentRuntimeSettings().PlusSharedCacheSessionEnabled)
	persisted, err = db.GetSystemSettings(context.Background())
	require.NoError(t, err)
	require.False(t, persisted.PlusSharedCacheSessionEnabled)
}
