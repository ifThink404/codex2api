package admin

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestLocalProxyAdminSettingsBindingProjectionAndPoolIsolation(t *testing.T) {
	h := newSIWCImportHandler(t)
	ctx := t.Context()
	n, err := h.db.InsertProxy(ctx, "http://normal.test:8080", "normal")
	require.NoError(t, err)
	l, err := h.db.InsertProxy(ctx, "http://127.0.0.1:1080", "host", database.ProxyPoolLocal)
	require.NoError(t, err)
	id, err := h.db.InsertAccount(ctx, "account", "rt", "http://normal.test:8080")
	require.NoError(t, err)
	require.NoError(t, h.store.LoadAccountByID(ctx, id))
	request := func(method, url, body string, f gin.HandlerFunc) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(method, url, strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		c.Params = gin.Params{{Key: "id", Value: fmt.Sprint(id)}}
		f(c)
		return w
	}
	w := request("PUT", "/api/admin/local-proxy-pool", `{"enabled":true}`, h.UpdateLocalProxyPool)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, l, h.store.LocalProxyRoute(id).ProxyID)
	w = request("PUT", "/api/admin/accounts/1/local-proxy", fmt.Sprintf(`{"proxy_id":%d}`, n), h.SetAccountLocalProxy)
	require.Equal(t, 400, w.Code)
	w = request("GET", "/api/admin/proxies?pool_type=local", "", h.ListProxies)
	require.Equal(t, 200, w.Code)
	var list struct {
		Proxies []database.ProxyRow `json:"proxies"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Proxies, 1)
	require.Equal(t, l, list.Proxies[0].ID)
	require.EqualValues(t, 1, list.Proxies[0].BoundCount)
	row, err := h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	item := h.buildAccountListSnapshotItem(row, nil, nil, nil, nil)
	require.Equal(t, l, item.LocalProxyID)
	require.True(t, accountListItemMatches(item, accountPageQuery{ProxyPool: "local", ProxyURL: fmt.Sprint(l), ProxyFilter: "this"}, ""))
	require.False(t, accountListItemMatches(item, accountPageQuery{ProxyPool: "local", ProxyURL: fmt.Sprint(n), ProxyFilter: "this"}, ""))
	require.NoError(t, h.db.UpdateProxyTestResult(ctx, l, "http://127.0.0.1:1080", database.ProxyTestStatusError, "", "", 0))
	require.NoError(t, h.store.ReloadProxyPool())
	require.Empty(t, h.store.LocalProxyRoute(id).URL)
	w = request("PUT", "/api/admin/local-proxy-pool", `{"enabled":false}`, h.UpdateLocalProxyPool)
	require.Equal(t, 200, w.Code)
	require.Empty(t, h.store.LocalProxyRoute(id).URL)
	require.False(t, h.store.LocalProxyRoute(id).Enabled)
	require.Equal(t, "local_pool_disabled", h.store.LocalProxyRoute(id).Reason)
	require.Equal(t, l, h.store.LocalProxyRoute(id).ProxyID)
	w = request("POST", "/api/admin/proxies/clean-error?pool_type=unknown", "", h.CleanErrorProxies)
	require.Equal(t, 400, w.Code)
	w = request("POST", "/api/admin/proxies/clean-error?pool_type=local", "", h.CleanErrorProxies)
	require.Equal(t, 200, w.Code, w.Body.String())
	_, err = h.db.GetProxy(ctx, n)
	require.NoError(t, err)
	require.Empty(t, h.store.LocalProxyRoute(id).URL)
}
