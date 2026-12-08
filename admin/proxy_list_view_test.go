package admin

import (
	"net/http/httptest"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestProxyListViewIncludesIndependentPoolState(t *testing.T) {
	h, db, _ := newImagesSettingsHandler(t)
	_, err := db.InsertProxy(t.Context(), "http://user:private-secret@normal.test:80", "Normal node")
	require.NoError(t, err)
	_, err = db.InsertProxy(t.Context(), "http://local.test:80", "Local node", database.ProxyPoolLocal)
	require.NoError(t, err)
	require.NoError(t, h.store.SetProxyPoolEnabled(true))
	require.NoError(t, db.SetLocalProxyPoolEnabled(t.Context(), false))
	require.NoError(t, h.store.ReloadProxyPool())
	h.store.SetModelProxyEnabled(false)
	for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
		for _, options := range []bool{false, true} {
			path := "/api/admin/proxies?pool_type=" + pool
			if options {
				path += "&view=options"
			}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest("GET", path, nil)
			h.ListProxies(c)
			require.Equal(t, 200, w.Code, w.Body.String())
			require.Len(t, gjson.Get(w.Body.String(), "proxies").Array(), 1)
			if options {
				require.False(t, gjson.Get(w.Body.String(), "proxies.0.url").Exists())
				require.NotContains(t, w.Body.String(), "private-secret")
			} else {
				require.Equal(t, pool == database.ProxyPoolNormal, gjson.Get(w.Body.String(), "pool_enabled").Bool())
				require.True(t, gjson.Get(w.Body.String(), "model_proxy_enabled").Exists())
				require.False(t, gjson.Get(w.Body.String(), "model_proxy_enabled").Bool())
			}
		}
	}
}
