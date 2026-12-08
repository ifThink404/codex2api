package admin

import (
	"database/sql"
	"net/http"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/codex2api/security"
	"github.com/stretchr/testify/require"
)

func TestRequestBodySettingsPersistReloadAndValidate(t *testing.T) {
	h, db, _ := newImagesSettingsHandler(t)
	security.SetRequestBodyFallback(64 << 20)
	t.Cleanup(func() { security.SetRequestBodyFallback(security.DefaultMaxRequestBodySize) })
	get := invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil)
	require.Equal(t, 64, decodeResponseCacheSettingsResponse(t, get).MaxRequestBodySizeMiB)
	// Unrelated saves must not freeze the legacy fallback into a new explicit value.
	res := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"site_name": "legacy"})
	require.Equal(t, 200, res.Code, res.Body.String())
	persisted, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.Zero(t, persisted.MaxRequestBodySizeMiB)
	for _, patch := range []map[string]any{
		{"max_request_body_size_mib": 96},
		{"site_name": "keep saved limit"},
		{"max_request_body_size_mib": nil},
	} {
		proxy.ApplyRuntimeSettings(proxy.DefaultRuntimeSettings()) // simulate stale replica
		res = invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, patch)
		require.Equal(t, 200, res.Code, res.Body.String())
		require.Equal(t, 96, decodeResponseCacheSettingsResponse(t, res).MaxRequestBodySizeMiB)
		require.Equal(t, 96<<20, security.MaxRequestBodySize())
		persisted, err = db.GetSystemSettings(t.Context())
		require.NoError(t, err)
		require.Equal(t, 96, persisted.MaxRequestBodySizeMiB)
		proxy.ApplyRuntimeSettings(proxy.DefaultRuntimeSettings())
		proxy.ApplyRuntimeSettingsFromSystem(persisted)
		require.Equal(t, 96<<20, security.MaxRequestBodySize())
	}
	for _, invalid := range []any{0, -1, 1025, 1.5, "64"} {
		res = invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"max_request_body_size_mib": invalid})
		require.Equal(t, 400, res.Code, res.Body.String())
		require.Equal(t, 96<<20, security.MaxRequestBodySize())
	}
	for _, boundary := range []int{1, 1024} {
		res = invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"max_request_body_size_mib": boundary})
		require.Equal(t, 200, res.Code, res.Body.String())
		require.Equal(t, boundary<<20, security.MaxRequestBodySize())
	}
}

func TestRequestBodySettingsFailedWriteKeepsLimit(t *testing.T) {
	h, _, path := newImagesSettingsHandler(t)
	before := security.MaxRequestBodySize()
	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer raw.Close()
	_, err = raw.Exec(`CREATE TRIGGER reject_body_settings BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'forced write failure'); END`)
	require.NoError(t, err)
	res := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"max_request_body_size_mib": 96})
	require.Equal(t, 500, res.Code, res.Body.String())
	require.Equal(t, before, security.MaxRequestBodySize())
}
