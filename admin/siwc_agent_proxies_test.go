package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCAgentBalanceBothPoolsStableSharedAndCapped(t *testing.T) {
	h := newSIWCImportHandler(t)
	var parent int64
	for i := 0; i < 9; i++ {
		id := fmt.Sprint("grant-", i)
		fields := siwcImportFields(t, id, "balance@example.test")
		_, got, _, err := h.db.SaveNewSIWCAuthorization(t.Context(), &database.SIWCRecord{ID: id, ClientID: id, Subject: fields["subject"].(string), Credentials: fields}, parent)
		require.NoError(t, err)
		parent = got
	}
	require.NoError(t, h.db.SetAccountProxyURLs(t.Context(), map[int64]string{parent: "http://parent.test:80"}))
	require.NoError(t, h.store.LoadAccountByID(t.Context(), parent))
	for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
		for i := 0; i < 2; i++ {
			_, err := h.db.InsertProxy(t.Context(), fmt.Sprintf("http://%s-%d.test:80", pool, i), fmt.Sprint(i), pool)
			require.NoError(t, err)
		}
	}
	require.NoError(t, h.store.ReloadProxyPool())
	balance := func(pool, mode string, cap int) gjson.Result {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("POST", "/proxies/auto-balance", strings.NewReader(fmt.Sprintf(`{"channel":"siwc_agents","pool_type":%q,"mode":%q,"max_per_proxy":%d}`, pool, mode, cap)))
		h.AutoBalanceProxies(c)
		require.Equal(t, 200, w.Code, w.Body.String())
		return gjson.Parse(w.Body.String())
	}
	for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
		first := balance(pool, "unbound", 2)
		require.EqualValues(t, 4, first.Get("assigned").Int())
		require.EqualValues(t, 5, first.Get("skipped").Int())
		next := balance(pool, "unbound", 0)
		require.EqualValues(t, 5, next.Get("assigned").Int())
		for _, d := range next.Get("distribution").Array() {
			require.Contains(t, []int64{4, 5}, d.Get("bound_count").Int())
		}
		stable := balance(pool, "all", 0)
		require.Zero(t, stable.Get("assigned").Int())
		require.EqualValues(t, 9, stable.Get("kept").Int())
	}
	row, err := h.db.GetAccountByID(t.Context(), parent)
	require.NoError(t, err)
	require.Equal(t, "http://parent.test:80", row.ProxyURL)
	agents, err := h.db.ListSIWCAgents(t.Context(), parent)
	require.NoError(t, err)
	for _, agent := range agents {
		require.Positive(t, agent.Settings.ProxyID)
		require.Positive(t, agent.Settings.LocalProxyID)
	}
}

func TestSIWCAgentAdminOperationsUseChildProxy(t *testing.T) {
	f := newSIWCAdminFixture(t)
	start, callback := f.start(t)
	w := f.request("POST", "/exchange-code", map[string]any{"session_id": start["session_id"], "callback_url": callback}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	id := gjson.Get(w.Body.String(), "id").String()
	parent, err := f.h.db.SIWCAccountID(t.Context(), id)
	require.NoError(t, err)
	normal, err := f.h.db.InsertProxy(t.Context(), "http://child-normal.test:80", "normal")
	require.NoError(t, err)
	local, err := f.h.db.InsertProxy(t.Context(), "http://child-local.test:80", "local", database.ProxyPoolLocal)
	require.NoError(t, err)
	require.NoError(t, f.h.db.SetLocalProxyPoolEnabled(t.Context(), true))
	for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
		_, err := f.h.db.UpdateSIWCProxyPoolSettings(t.Context(), pool, new(true), nil)
		require.NoError(t, err)
	}
	f.h.store = auth.NewStore(f.h.db, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(f.h.store.Stop)
	require.NoError(t, f.h.store.LoadAccountByID(t.Context(), parent))
	w = f.request("PATCH", "/registrations/"+id+"/agent", map[string]any{"proxy_id": normal, "local_proxy_id": local}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	w = f.request("PATCH", "/registrations/"+id+"/agent", map[string]any{"proxy_id": local}, true)
	require.Equal(t, 400, w.Code, "cannot bind wrong pool")
	// An invalid historical parent proxy should not block a healthy child
	// from refreshing, loading its models, or reauthorizing on its own exit.
	require.NoError(t, f.h.db.SetAccountProxyURLs(t.Context(), map[int64]string{parent: "http://[bad"}))
	require.NoError(t, f.h.store.ReloadSIWCAccount(t.Context(), parent))
	var used []string
	f.h.siwcState.newClient = func(proxy string) (*auth.SIWCClient, error) {
		used = append(used, proxy)
		return &auth.SIWCClient{HTTP: &http.Client{Transport: siwcAdminTransport(func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/models") {
				return siwcAdminResponse(map[string]any{"data": []map[string]string{{"id": "gpt-6-astra"}}}), nil
			}
			return siwcAdminResponse(map[string]any{"access_token": "new-at", "refresh_token": "new-rt", "token_type": "Bearer", "expires_in": 3600}), nil
		})}}, nil
	}
	policy := auth.CurrentProxyPurposePolicy()
	t.Cleanup(func() { auth.SetProxyPurposePolicy(policy) })
	for _, normalPurpose := range []bool{true, false} {
		next := policy
		next.SIWCRefresh = normalPurpose
		next.Models = normalPurpose
		auth.SetProxyPurposePolicy(next)
		want := "http://child-normal.test:80"
		if !normalPurpose {
			want = "http://child-local.test:80"
		}
		r, err := f.h.db.GetSIWCRecord(t.Context(), id)
		require.NoError(t, err)
		used = nil
		w = f.request("POST", "/registrations/"+id+"/refresh", map[string]any{"revision": r.Revision}, true)
		require.Equal(t, 200, w.Code, w.Body.String())
		require.Equal(t, []string{want}, used)
		used = nil
		w = f.request("POST", "/registrations/"+id+"/models", map[string]any{}, true)
		require.Equal(t, 200, w.Code, w.Body.String())
		require.Equal(t, []string{want}, used)
	}
	used = nil
	w = f.request("POST", "/generate-auth-url", map[string]any{"account_id": parent, "registration_id": id}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, []string{"http://child-normal.test:80"}, used)
	var generated map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &generated))
	require.Equal(t, "http://child-normal.test:80", f.h.siwcState.pending[generated["session_id"].(string)].proxyURL)
	w = f.request("POST", "/generate-auth-url", map[string]any{"account_id": parent, "registration_id": id, "proxy_url": "http://parent.test:80"}, true)
	require.Equal(t, 409, w.Code)

	require.NoError(t, f.h.db.SetAccountProxyURLs(t.Context(), map[int64]string{parent: "http://parent.test:80"}))
	require.NoError(t, f.h.store.ReloadSIWCAccount(t.Context(), parent))
	_, err = f.h.db.UpdateSIWCProxyPoolSettings(t.Context(), database.ProxyPoolNormal, new(false), nil)
	require.NoError(t, err)
	require.NoError(t, f.h.store.ReloadSIWCProxyPoolSettings(t.Context(), database.ProxyPoolNormal))
	next := policy
	next.SIWCRefresh, next.Models = true, true
	auth.SetProxyPurposePolicy(next)
	r, err := f.h.db.GetSIWCRecord(t.Context(), id)
	require.NoError(t, err)
	used = nil
	w = f.request("POST", "/registrations/"+id+"/refresh", map[string]any{"revision": r.Revision}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	w = f.request("POST", "/registrations/"+id+"/models", map[string]any{}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	w = f.request("POST", "/generate-auth-url", map[string]any{"account_id": parent, "registration_id": id, "proxy_url": "http://child-normal.test:80"}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, []string{"http://parent.test:80", "http://parent.test:80", "http://parent.test:80"}, used)
}
