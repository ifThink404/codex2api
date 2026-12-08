package auth

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCModelProxyDisabledKeepsTokenRefreshProxy(t *testing.T) {
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "siwc-proxy.db"))
	require.NoError(t, err)
	defer db.Close()
	const maintenanceProxy = "http://proxy.test:8080"
	const localURL = "http://local.test:8080"
	_, err = db.InsertProxy(t.Context(), localURL, "local", database.ProxyPoolLocal)
	require.NoError(t, err)
	require.NoError(t, db.SetLocalProxyPoolEnabled(t.Context(), true))
	oldPolicy := CurrentProxyPurposePolicy()
	t.Cleanup(func() { SetProxyPurposePolicy(oldPolicy) })
	SetProxyPurposePolicy(database.DefaultProxyPurposePolicy())
	credential := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_synthetic", Subject: "subject", Email: "synthetic@example.test", AccessToken: "old-at", RefreshToken: "old-rt", Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}, ExpiresAt: time.Now().Add(time.Minute), AuthorizationProfile: SIWCProfileOpenClaw}
	fields, err := SIWCCredentialFields(credential)
	require.NoError(t, err)
	require.NoError(t, db.InsertSIWCRecord(t.Context(), &database.SIWCRecord{ID: "reg-model-proxy", ClientID: credential.ClientID, Subject: credential.Subject, Credentials: fields, ProxyURL: maintenanceProxy}))
	id, err := db.EnsureSIWCAccount(t.Context(), "reg-model-proxy")
	require.NoError(t, err)
	store := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2, ModelProxyDisabled: true})
	defer store.Stop()
	require.NoError(t, store.LoadAccountByID(t.Context(), id))
	account := store.FindByID(id)
	require.Equal(t, maintenanceProxy, account.GetProxyURL())
	calls := 0
	wantProxy := maintenanceProxy
	store.siwcClientFactory = func(proxyURL string) (*SIWCClient, error) {
		require.Equal(t, wantProxy, proxyURL)
		return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			require.Equal(t, SIWCTokenURL, r.URL.String())
			return siwcTestResponse(200, map[string]interface{}{"access_token": "new-at", "refresh_token": "new-rt", "token_type": "Bearer", "expires_in": 3600}), nil
		})}}, nil
	}
	value, _, err := store.SIWCAccountCredentialsAfterRejection(WithSIWCRequestProxy(t.Context(), localURL), account, "old-at")
	require.NoError(t, err)
	require.Equal(t, "new-at", value.AccessToken)
	require.Equal(t, 1, calls)
	modelProxy, usable := store.ResolveUsableModelProxyForAccount(account)
	require.True(t, usable)
	require.Equal(t, localURL, modelProxy)
	policy := CurrentProxyPurposePolicy()
	policy.SIWCRefresh = false
	SetProxyPurposePolicy(policy)
	wantProxy = localURL
	_, _, err = store.SIWCAccountCredentialsAfterRejection(WithSIWCRequestProxy(t.Context(), maintenanceProxy), account, "new-at")
	require.NoError(t, err)
	require.Equal(t, 2, calls, "SIWC refresh must follow its own purpose even when inference uses another route")
	require.Empty(t, account.GetAccessToken(), "SIWC refresh must remain isolated from Codex credentials")
}
