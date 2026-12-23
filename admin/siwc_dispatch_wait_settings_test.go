package admin

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestSIWCDispatchWaitMaxMSDefaultValidateAndHotReload(t *testing.T) {
	previous := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previous) })
	h, db, _ := newImagesSettingsHandler(t)

	read := func() int {
		resp := invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil)
		require.Equal(t, http.StatusOK, resp.Code)
		var body map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
		var value int
		require.NoError(t, json.Unmarshal(body["siwc_dispatch_wait_max_ms"], &value))
		return value
	}
	require.Equal(t, 2000, read())
	require.Equal(t, 2000, proxy.CurrentRuntimeSettings().SIWCDispatchWaitMaxMS)

	for _, value := range []int{1000, 2000, 3000, 30000} {
		resp := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"siwc_dispatch_wait_max_ms": value})
		require.Equal(t, http.StatusOK, resp.Code)
		require.Equal(t, value, read())
		saved, err := db.GetSystemSettings(t.Context())
		require.NoError(t, err)
		require.Equal(t, value, saved.SIWCDispatchWaitMaxMS)
		require.Equal(t, value, proxy.CurrentRuntimeSettings().SIWCDispatchWaitMaxMS)
	}
	for _, bad := range []any{999, 30001, 0, -100, "2000"} {
		resp := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"siwc_dispatch_wait_max_ms": bad})
		require.Equal(t, http.StatusBadRequest, resp.Code)
		require.Equal(t, 30000, read())
	}
	require.Equal(t, 2000, database.NormalizeSIWCDispatchWaitMaxMS(0))
	require.Equal(t, 2000, database.NormalizeSIWCDispatchWaitMaxMS(50000))
}
