package admin

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCProxyExitCountSettingsIndependentAndValidated(t *testing.T) {
	h := newSIWCImportHandler(t)
	for _, tc := range []struct {
		pool, value string
		status      int
	}{{"normal", "3", 200}, {"local", "7", 200}, {"normal", "0", 400}, {"local", "65", 400}, {"normal", "4.5", 400}, {"invalid", "5", 400}} {
		t.Run(tc.pool+tc.value, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest("PUT", "/proxies/siwc-exits", strings.NewReader(fmt.Sprintf(`{"pool_type":%q,"exits_per_agent":%s}`, tc.pool, tc.value)))
			h.UpdateSIWCProxyPoolSettings(c)
			require.Equal(t, tc.status, w.Code, w.Body.String())
		})
	}
	normal, err := h.db.SIWCProxyExitCount(t.Context(), database.ProxyPoolNormal)
	require.NoError(t, err)
	require.Equal(t, 3, normal)
	local, err := h.db.SIWCProxyExitCount(t.Context(), database.ProxyPoolLocal)
	require.NoError(t, err)
	require.Equal(t, 7, local)
}

func TestSIWCChildProxyPoolAdminSwitchIsIndependent(t *testing.T) {
	h := newSIWCImportHandler(t)
	require.NoError(t, h.store.SetProxyPoolEnabled(true))
	put := func(body string, status int) gjson.Result {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("PUT", "/proxies/siwc-exits", strings.NewReader(body))
		h.UpdateSIWCProxyPoolSettings(c)
		require.Equal(t, status, w.Code, w.Body.String())
		return gjson.Parse(w.Body.String())
	}
	checkList := func(pool string, master, child bool, count int) {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/proxies?pool_type="+pool, nil)
		h.ListProxies(c)
		require.Equal(t, 200, w.Code, w.Body.String())
		json := gjson.Parse(w.Body.String())
		require.Equal(t, master, json.Get("pool_enabled").Bool())
		require.True(t, json.Get("siwc_child_pool_enabled").Exists())
		require.Equal(t, child, json.Get("siwc_child_pool_enabled").Bool())
		require.Equal(t, child, h.store.SIWCChildProxyPoolEnabled(pool))
		require.EqualValues(t, count, json.Get("siwc_exits_per_agent").Int())
	}
	put(`{"pool_type":"normal","enabled":true,"exits_per_agent":6}`, 200)
	got := put(`{"pool_type":"normal","enabled":false}`, 200)
	require.False(t, got.Get("enabled").Bool())
	require.EqualValues(t, 6, got.Get("exits_per_agent").Int())
	put(`{"pool_type":"local","enabled":true}`, 200)
	put(`{"pool_type":"local","exits_per_agent":8}`, 200)
	put(`{"pool_type":"local","enabled":false,"exits_per_agent":65}`, 400)
	put(`{"pool_type":"local","enabled":"false"}`, 400)
	put(`{"pool_type":"local","enabled":null}`, 400)
	checkList("normal", true, false, 6)
	checkList("local", false, true, 8)
}
