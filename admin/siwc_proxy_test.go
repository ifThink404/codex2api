package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCManualRefreshUsesConfiguredPurposeEgress(t *testing.T) {
	original := auth.CurrentProxyPurposePolicy()
	defer auth.SetProxyPurposePolicy(original)
	for _, tc := range []struct {
		name            string
		ordinary, local bool
		want            string
	}{
		{"ordinary", true, true, "http://ordinary.example:8080"},
		{"local", false, true, "http://local.example:8000"},
		{"direct", false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSIWCAdminFixture(t)
			start, callback := f.start(t)
			w := f.request("POST", "/exchange-code", map[string]interface{}{"session_id": start["session_id"], "callback_url": callback}, true)
			require.Equal(t, 200, w.Code, w.Body.String())
			var saved map[string]interface{}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &saved))
			id := saved["id"].(string)
			parent, err := f.h.db.SIWCAccountID(t.Context(), id)
			require.NoError(t, err)
			require.NoError(t, f.h.db.SetAccountProxyURLs(t.Context(), map[int64]string{parent: "http://ordinary.example:8080"}))
			if tc.local {
				_, err := f.h.db.InsertProxy(t.Context(), "http://local.example:8000", "local", database.ProxyPoolLocal)
				require.NoError(t, err)
				require.NoError(t, f.h.db.SetLocalProxyPoolEnabled(t.Context(), true))
			}
			store := auth.NewStore(f.h.db, nil, &database.SystemSettings{MaxConcurrency: 10})
			t.Cleanup(store.Stop)
			f.h.store = store
			require.NoError(t, store.LoadAccountByID(t.Context(), parent))
			policy := original
			policy.SIWCRefresh = tc.ordinary
			auth.SetProxyPurposePolicy(policy)
			f.h.siwcState.newClient = func(proxy string) (*auth.SIWCClient, error) {
				require.Equal(t, tc.want, proxy)
				return &auth.SIWCClient{HTTP: &http.Client{Transport: siwcAdminTransport(func(r *http.Request) (*http.Response, error) {
					require.Equal(t, auth.SIWCTokenURL, r.URL.String())
					return siwcAdminResponse(map[string]interface{}{"access_token": "new-at", "refresh_token": "new-rt", "token_type": "Bearer", "expires_in": 3600}), nil
				})}}, nil
			}
			w = f.request("POST", "/registrations/"+id+"/refresh", map[string]interface{}{"revision": 1}, true)
			require.Equal(t, 200, w.Code, w.Body.String())
		})
	}
}

func TestSIWCReauthorizationUsesCurrentAccountProxy(t *testing.T) {
	f := newSIWCAdminFixture(t)
	ctx := context.Background()
	// The original registration remembers a proxy which the account no longer uses.
	w := f.request("POST", "/generate-auth-url", map[string]interface{}{"proxy_url": "http://old.example:8080"}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var start map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &start))
	u, err := url.Parse(start["auth_url"].(string))
	require.NoError(t, err)
	f.nonce = u.Query().Get("nonce")
	callback := start["redirect_uri"].(string) + "?" + url.Values{"code": {"code"}, "state": {u.Query().Get("state")}, "client_id": {"oaiapp_test"}}.Encode()
	w = f.request("POST", "/exchange-code", map[string]interface{}{"session_id": start["session_id"], "callback_url": callback}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var saved map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &saved))
	registration := saved["id"].(string)
	id, err := f.h.db.SIWCAccountID(ctx, registration)
	require.NoError(t, err)
	group, err := f.h.db.CreateAccountGroup(ctx, "current route", "", "", 0, 0, sql.NullInt64{})
	require.NoError(t, err)

	for _, tc := range []struct {
		name, pin, groupProxy, override, want string
		registrationOnly                      bool
		childPool                             bool
	}{
		{name: "changed pin", pin: "http://current.example:8080", want: "http://current.example:8080"},
		{name: "registration lookup", pin: "http://current.example:8080", want: "http://current.example:8080", registrationOnly: true},
		{name: "cleared pin uses global", want: "http://global.example:8080"},
		{name: "inherited group", groupProxy: "socks5://group.example:1080", want: "socks5://group.example:1080"},
		{name: "off follows parent despite override", pin: "http://current.example:8080", override: "http://selected.example:8080", want: "http://current.example:8080"},
		{name: "on allows override for unpinned grant", childPool: true, pin: "http://current.example:8080", override: "http://selected.example:8080", want: "http://selected.example:8080"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, f.h.db.SetAccountProxyURLs(ctx, map[int64]string{id: tc.pin}))
			_, err := f.h.db.UpdateSIWCProxyPoolSettings(ctx, database.ProxyPoolNormal, &tc.childPool, nil)
			require.NoError(t, err)
			store := auth.NewStore(f.h.db, nil, &database.SystemSettings{MaxConcurrency: 10, ProxyURL: "http://global.example:8080"})
			t.Cleanup(store.Stop)
			f.h.store = store
			groups := []int64{}
			if tc.groupProxy != "" {
				groups = append(groups, group)
				store.SetGroupProxyURLs(group, []string{tc.groupProxy})
			}
			require.NoError(t, f.h.db.SetAccountGroups(ctx, id, groups))
			request := map[string]interface{}{"account_id": id}
			if tc.registrationOnly {
				request = map[string]interface{}{"registration_id": registration}
			}
			if tc.override != "" {
				request["proxy_url"] = tc.override
			}
			w := f.request("POST", "/generate-auth-url", request, true)
			require.Equal(t, 200, w.Code, w.Body.String())
			var result map[string]interface{}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
			pending := f.h.siwcState.pending[result["session_id"].(string)]
			require.Equal(t, tc.want, pending.proxyURL)
			row, err := f.h.db.GetAccountByID(ctx, id)
			require.NoError(t, err)
			require.Equal(t, tc.pin, row.ProxyURL, "opening authorization must not change account settings")
		})
	}
}

func TestSIWCNewGrantOnCodexAccountUsesEffectiveProxy(t *testing.T) {
	f := newSIWCAdminFixture(t)
	ctx := context.Background()
	id, err := f.h.db.InsertAccount(ctx, "codex", "codex-rt", "http://codex.example:8080")
	require.NoError(t, err)
	f.h.store = auth.NewStore(f.h.db, nil, &database.SystemSettings{MaxConcurrency: 10, ProxyURL: "http://global.example:8080"})
	t.Cleanup(f.h.store.Stop)
	w := f.request("POST", "/generate-auth-url", map[string]interface{}{"account_id": id}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var result map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	pending := f.h.siwcState.pending[result["session_id"].(string)]
	require.Equal(t, "http://codex.example:8080", pending.proxyURL)
	require.Equal(t, id, pending.accountID)
	require.Nil(t, pending.record)
	row, err := f.h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "codex-rt", row.GetCredential("refresh_token"))
	require.Empty(t, row.GetCredential(auth.SIWCRegistrationCredentialKey))
}

func TestSIWCAuthorizationWithEmptyPoolGoesDirect(t *testing.T) {
	f := newSIWCAdminFixture(t)
	id, err := f.h.db.InsertAccount(context.Background(), "codex", "codex-rt", "")
	require.NoError(t, err)
	f.h.store = auth.NewStore(f.h.db, nil, &database.SystemSettings{MaxConcurrency: 10, ProxyPoolEnabled: true})
	t.Cleanup(f.h.store.Stop)
	w := f.request("POST", "/generate-auth-url", map[string]interface{}{"account_id": id}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Len(t, f.h.siwcState.pending, 1)
	for _, pending := range f.h.siwcState.pending {
		require.Empty(t, pending.proxyURL)
	}
}

func TestSIWCDualRouteReauthorizationKeepsStoredProxy(t *testing.T) {
	f := newSIWCAdminFixture(t)
	ctx := t.Context()
	primary := &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_primary",
		Subject: "subject", Email: "same@example.test", AccessToken: "test-primary", RefreshToken: "test-refresh",
		AuthorizationProfile: auth.SIWCProfileOpenClaw, RedirectURI: auth.SIWCOpenClawRedirectURI,
		ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
	fields, err := auth.SIWCCredentialFields(primary)
	require.NoError(t, err)
	_, parent, _, err := f.h.db.SaveNewSIWCAuthorization(ctx, &database.SIWCRecord{
		ID: "primary", ClientID: primary.ClientID, Subject: primary.Subject, Credentials: fields,
	}, 0)
	require.NoError(t, err)
	start, callback := f.start(t)
	w := f.request("POST", "/exchange-code", map[string]any{"session_id": start["session_id"], "callback_url": callback}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var created struct{ ID string }
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	before, err := f.h.db.GetSIWCRecord(ctx, created.ID)
	require.NoError(t, err)

	f.h.store = auth.NewStore(f.h.db, nil, &database.SystemSettings{MaxConcurrency: 100})
	t.Cleanup(f.h.store.Stop)
	require.NoError(t, f.h.store.LoadAccountByID(ctx, parent))
	const secondary = "http://user:pass@secondary.test:8080"
	require.NoError(t, auth.SetSIWCSecondaryProxyURL(secondary))
	t.Cleanup(func() { _ = auth.ReloadSIWCSecondaryProxyFromEnv() })
	client := f.h.siwcState.newClient
	f.h.siwcState.newClient = func(route string) (*auth.SIWCClient, error) {
		require.Equal(t, secondary, route)
		return client(route)
	}
	w = f.request("POST", "/generate-auth-url", map[string]any{"registration_id": created.ID}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &start))
	u, err := url.Parse(start["auth_url"].(string))
	require.NoError(t, err)
	f.nonce = u.Query().Get("nonce")
	callback = start["redirect_uri"].(string) + "?" + url.Values{"code": {"returning-code"}, "state": {u.Query().Get("state")}}.Encode()
	w = f.request("POST", "/exchange-code", map[string]any{"session_id": start["session_id"], "callback_url": callback}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	after, err := f.h.db.GetSIWCRecord(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, before.ProxyURL, after.ProxyURL)
	require.Greater(t, after.Revision, before.Revision)
}
