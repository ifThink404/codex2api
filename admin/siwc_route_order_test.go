package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestAgentRouteOrderAdminSaveProbeAndConflict(t *testing.T) {
	db := newTestAdminDB(t)
	s := auth.NewStore(db, nil, &database.SystemSettings{})
	defer s.Stop()
	h := &Handler{db: db, store: s, adminSecretEnv: "test-secret"}
	h.proxyProbe = func(_ context.Context, address, lang string) proxyProbeResult {
		require.Equal(t, "socks5://user:secret-pass@unit.test:31081", address)
		return proxyProbeResult{Success: true, IP: "192.0.2.10", LatencyMs: 3}
	}
	r := gin.New()
	api := r.Group("/api/admin", h.adminAuthMiddleware())
	api.GET("/siwc-agent-routes", h.GetAgentRouteOrder)
	api.PUT("/siwc-agent-routes", h.SaveAgentRouteOrder)
	api.POST("/siwc-agent-routes/:line/test", h.TestAgentRoute)
	call := func(method, suffix string, body any, admin bool) (int, string) {
		t.Helper()
		b, err := json.Marshal(body)
		require.NoError(t, err)
		q := httptest.NewRequest(method, "/api/admin/siwc-agent-routes"+suffix, bytes.NewReader(b))
		q.Header.Set("Content-Type", "application/json")
		if admin {
			q.Header.Set("X-Admin-Key", "test-secret")
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, q)
		require.False(t, strings.Contains(w.Body.String(), "secret-pass"))
		return w.Code, w.Body.String()
	}
	status, _ := call("GET", "", nil, false)
	require.Equal(t, 401, status)
	status, data := call("GET", "", nil, true)
	require.Equal(t, 200, status, data)
	require.False(t, gjson.Get(data, "enabled").Bool())
	order := database.SIWCRouteOrder{Enabled: true, Lines: []database.SIWCRouteLine{{ID: "primary", Enabled: false}, {ID: "line-jp", Name: "Tokyo", URL: "socks5://user:secret-pass@unit.test:31081", Enabled: true}}}
	status, data = call("PUT", "", order, true)
	require.Equal(t, 200, status, data)
	status, _ = call("PUT", "", order, true)
	require.Equal(t, 409, status)
	status, data = call("GET", "", nil, true)
	require.Equal(t, 200, status, data)
	require.Equal(t, "line-jp", gjson.Get(data, "lines.0.id").Str)
	require.Equal(t, "socks5://unit.test:31081", gjson.Get(data, "lines.0.endpoint").Str)
	require.False(t, gjson.Get(data, "lines.0.url").Exists())
	status, data = call("POST", "/line-jp/test", map[string]int{"revision": 1}, true)
	require.Equal(t, 200, status, data)
	require.Equal(t, "192.0.2.10", gjson.Get(data, "ip").Str)
	_, data = call("GET", "", nil, true)
	require.Equal(t, "192.0.2.10", gjson.Get(data, "probes.line-jp.ip").Str)
	order.Revision = 1
	order.Lines[1].URL = ""
	order.Lines[1].Enabled = false
	status, _ = call("PUT", "", order, true)
	require.Equal(t, 400, status)
	order.Enabled = false
	status, data = call("PUT", "", order, true)
	require.Equal(t, 200, status, data)
	stored, err := db.SIWCRouteOrder(t.Context())
	require.NoError(t, err)
	require.Contains(t, stored.Lines[1].URL, "secret-pass")
	_, data = call("GET", "", nil, true)
	require.Equal(t, "192.0.2.10", gjson.Get(data, "probes.line-jp.ip").Str)
	order.Revision = 2
	order.Lines[1].URL = "http://changed.test:1080"
	status, _ = call("PUT", "", order, true)
	require.Equal(t, 200, status)
	_, data = call("GET", "", nil, true)
	require.False(t, gjson.Get(data, "probes.line-jp").Exists())
	status, _ = call("POST", "/line-jp/test", map[string]int{"revision": 1}, true)
	require.Equal(t, 409, status)
}

func TestAgentRoutePreviewDoesNotPublishBeforeReload(t *testing.T) {
	h, _, id := siwcAccountRowsFixture(t)
	ctx := t.Context()
	order := database.SIWCRouteOrder{Enabled: true, Lines: []database.SIWCRouteLine{{ID: "line-z", Name: "Z", Enabled: true, URL: "http://user:private@new.test:8080"}, {ID: "primary", Enabled: true}}}
	require.NoError(t, h.db.SaveSIWCRouteOrder(ctx, order))
	a := h.store.FindByID(id)
	before := a.SIWCIncidentRouteGroup("row-agent-0")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("GET", "/", nil)
	h.GetAgentRouteOrder(c)
	require.Equal(t, 200, w.Code)
	require.Equal(t, "line-z", gjson.GetBytes(w.Body.Bytes(), "members.0.current").Str)
	require.NotContains(t, w.Body.String(), "private")
	require.Equal(t, before, a.SIWCIncidentRouteGroup("row-agent-0"))
	require.NoError(t, h.store.ReloadSIWCRouteOrder(ctx))
	require.Equal(t, "line-z", a.SIWCIncidentRouteGroup("row-agent-0"))
}
