package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/internal/swgateway"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCAgentAuthorizationChoiceAndPrivateAdminSnapshot(t *testing.T) {
	f := newSIWCAdminFixture(t)
	ctx := context.Background()
	var parent int64
	for i := 0; i < 2; i++ {
		id := fmt.Sprint("child-", i)
		v := &auth.SIWCCredentials{Type: "chatgpt_siwc", AuthorizationProfile: auth.SIWCProfileOpenClaw, RedirectURI: auth.SIWCOpenClawRedirectURI, Issuer: auth.SIWCIssuer, ClientID: "oaiapp_" + id, Subject: "subject", Email: "same@example.test", AccessToken: "at-" + id, RefreshToken: "rt-" + id, ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
		fields, err := auth.SIWCCredentialFields(v)
		require.NoError(t, err)
		_, parent, _, err = f.h.db.SaveNewSIWCAuthorization(ctx, &database.SIWCRecord{ID: id, ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}, parent)
		require.NoError(t, err)
		_, err = f.h.db.SaveSIWCAgentWarmup(ctx, parent, id, database.SIWCAgentWarmupState{FirstUsedAtMS: time.Now().Add(-time.Hour).UnixMilli()})
		require.NoError(t, err)
	}
	f.h.store = auth.NewStore(f.h.db, nil, &database.SystemSettings{MaxConcurrency: 100})
	t.Cleanup(f.h.store.Stop)
	require.NoError(t, f.h.store.LoadAccountByID(ctx, parent))
	for _, tc := range []struct {
		data   map[string]interface{}
		client string
	}{
		{map[string]interface{}{"account_id": parent, "new_registration": true}, auth.SIWCDynamicClientID},
		{map[string]interface{}{"account_id": parent, "registration_id": "child-1"}, "oaiapp_child-1"},
		{map[string]interface{}{"account_id": parent}, "oaiapp_child-0"},
	} {
		w := f.request("POST", "/generate-auth-url", tc.data, true)
		require.Equal(t, 200, w.Code, w.Body.String())
		u, err := url.Parse(gjson.GetBytes(w.Body.Bytes(), "auth_url").String())
		require.NoError(t, err)
		require.Equal(t, tc.client, u.Query().Get("client_id"))
	}
	w := f.request("POST", "/generate-auth-url", map[string]interface{}{"account_id": parent, "new_registration": true, "registration_id": "child-1"}, true)
	require.Equal(t, 400, w.Code)
	path := fmt.Sprintf("/accounts/%d/agents", parent)
	observed := time.Now().UTC().Truncate(time.Microsecond)
	require.NoError(t, f.h.db.SaveSIWCGatewayObservations(ctx, []swgateway.Observation{{
		Key: swgateway.Key{AccountID: parent, RegistrationID: "child-1"}, Host: "chat.gateway.unified-166.api.openai.com",
		ServerNumber: 166, ObservedAt: observed, Transport: "http",
	}}))
	require.Equal(t, 401, f.request("GET", path, nil, false).Code)
	w = f.request("GET", path, nil, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Len(t, gjson.GetBytes(w.Body.Bytes(), "agents").Array(), 2)
	require.False(t, gjson.GetBytes(w.Body.Bytes(), "agents.0.last_gateway").Exists())
	last := gjson.GetBytes(w.Body.Bytes(), "agents.1.last_gateway")
	require.Equal(t, "chat.gateway.unified-166.api.openai.com", last.Get("host").String())
	require.EqualValues(t, 166, last.Get("server_number").Int())
	require.Equal(t, observed.Format(time.RFC3339Nano), last.Get("observed_at").String())
	require.Equal(t, "http", last.Get("transport").String())
	require.False(t, gjson.GetBytes(w.Body.Bytes(), "gateway_observations_unavailable").Bool())
	require.EqualValues(t, 900, gjson.GetBytes(w.Body.Bytes(), "concurrency_limit").Int())
	require.EqualValues(t, 900, gjson.GetBytes(w.Body.Bytes(), "default_concurrency").Int())
	require.EqualValues(t, 900, gjson.GetBytes(w.Body.Bytes(), "agents.0.limit").Int())
	for _, secret := range []string{"at-child", "rt-child", "oaiapp_", "access_token", "refresh_token", "subject"} {
		require.NotContains(t, w.Body.String(), secret)
	}
	// Dual routing overrides saved proxy-pool settings, but does not multiply
	// capacity. The read endpoint reports only safe labels and stored locations.
	t.Setenv("SIWC_SECONDARY_PROXY_LABEL", "BHS")
	require.NoError(t, auth.SetSIWCSecondaryProxyURL("socks5://private-user:secret-pass@secondary.test:31080"))
	t.Cleanup(func() { _ = auth.ReloadSIWCSecondaryProxyFromEnv() })
	const primaryProxy = "http://primary.test:8080"
	proxyID, err := f.h.db.InsertProxy(ctx, primaryProxy, "California node")
	require.NoError(t, err)
	require.NoError(t, f.h.db.UpdateProxyLocationSettings(ctx, proxyID, nil, nil, nil, nil, database.ProxyLocationOverrides{CountryCode: new("US"), Region: new("California")}))
	require.NoError(t, f.h.store.ReloadProxyPool())
	f.h.store.ApplyAccountProxyURL(parent, primaryProxy)
	w = f.request("GET", path, nil, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	for i, group := range []string{"primary", "secondary"} {
		row := gjson.GetBytes(w.Body.Bytes(), fmt.Sprintf("agents.%d", i))
		require.Equal(t, group, row.Get("route_group").Str)
		require.Equal(t, "proxy", row.Get("model_egress.kind").Str)
	}
	require.Equal(t, "US", gjson.GetBytes(w.Body.Bytes(), "agents.0.model_egress.country").Str)
	require.Equal(t, "California", gjson.GetBytes(w.Body.Bytes(), "agents.0.model_egress.region").Str)
	require.Equal(t, "BHS", gjson.GetBytes(w.Body.Bytes(), "agents.1.model_egress.label").Str)
	require.False(t, gjson.GetBytes(w.Body.Bytes(), "agents.1.model_egress.country").Exists())
	require.EqualValues(t, 166, gjson.GetBytes(w.Body.Bytes(), "agents.1.last_gateway.server_number").Int())
	for _, secret := range []string{"private-user", "secret-pass", "secondary.test", "socks5://"} {
		require.NotContains(t, w.Body.String(), secret)
	}
	w = f.request("PATCH", "/registrations/child-0/agent", map[string]interface{}{"label": "任务 A", "enabled": false, "concurrency": 2}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	rows, err := f.h.db.ListActive(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	agents, err := f.h.db.ListSIWCAgents(ctx, parent)
	require.NoError(t, err)
	require.False(t, agents[0].Settings.Enabled)
	require.True(t, agents[1].Settings.Enabled)
	w = f.request("GET", path, nil, true)
	require.EqualValues(t, 900, gjson.GetBytes(w.Body.Bytes(), "concurrency_limit").Int())
	w = f.request("PATCH", "/registrations/child-1/agent", map[string]interface{}{"concurrency": -1}, true)
	require.Equal(t, 200, w.Code, "retired concurrency field is ignored for old clients")
	w = f.request("GET", path, nil, true)
	require.EqualValues(t, 900, gjson.GetBytes(w.Body.Bytes(), "agents.1.limit").Int())
	require.False(t, gjson.GetBytes(w.Body.Bytes(), "agents.1.concurrency").Exists())
	data, _ := json.Marshal(agents[0].Settings)
	require.Contains(t, string(data), "任务 A")
}
