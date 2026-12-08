package auth

import (
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestModelProxyPolicySeparatesMaintenanceAndDispatch(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, ProxyPoolEnabled: true})
	defer store.Stop()
	account := &Account{DBID: 901, AccessToken: "synthetic", Status: StatusReady, ProxyURL: "http://proxy.test:8080"}
	store.AddAccount(account)
	require.True(t, store.ModelProxyEnabled(), "upgrades must retain proxy use")
	proxyURL, usable := store.ResolveUsableModelProxyForAccount(account)
	require.Equal(t, account.ProxyURL, proxyURL)
	require.True(t, usable)

	store.SetModelProxyEnabled(false)
	proxyURL, usable = store.ResolveUsableModelProxyForAccount(account)
	require.Empty(t, proxyURL)
	require.True(t, usable)
	proxyURL, usable = store.ResolveUsableProxyForAccount(account)
	require.Equal(t, account.ProxyURL, proxyURL, "maintenance must keep the original proxy")
	require.True(t, usable)
	require.True(t, store.affinityProxyStillValid(account.ID(), account.ProxyURL))

	unbound := &Account{DBID: 902}
	_, usable = store.ResolveUsableProxyForAccount(unbound)
	require.True(t, usable, "an empty enabled pool permits direct maintenance")
	require.True(t, store.accountHasUsableEgress(unbound), "direct model dispatch is independent of pool health")
	store.SetModelProxyEnabled(true)
	require.True(t, store.accountHasUsableEgress(unbound))
}
