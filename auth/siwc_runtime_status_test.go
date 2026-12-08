package auth

import (
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCRuntimeDisabledAgentsRemainDisabledAfterCredentialRefresh(t *testing.T) {
	store, a := agentStoreFixture(t, 5, 5)
	native := false
	a.mu.Lock()
	a.CodexNative, a.CodexBPS, a.SIWCEnabled = &native, false, true
	a.RefreshToken = "native-rt-is-not-an-active-refresh"
	a.mu.Unlock()
	p := a.siwcPool()
	p.mu.Lock()
	for _, child := range p.agents {
		child.settings.Enabled = false
	}
	p.mu.Unlock()
	store.siwcAgentChanged(a)
	require.Equal(t, "siwc_agents_disabled", a.RuntimeStatus())
	require.Equal(t, "siwc_agents_disabled", a.GetAccountListRuntimeSnapshot().Status)
	require.False(t, a.IsAvailable())
	// Manual testing intentionally accepts a disabled grant. Normal dispatch does not.
	require.True(t, p.availableForRequest("", false, 5, true))
	require.False(t, p.availableForRequest("", false, 5, false))
	p.mu.Lock()
	id, revision := p.agents[0].id, p.agents[0].revision
	refreshed := *p.agents[0].credential
	p.mu.Unlock()
	refreshed.AccessToken = "new-valid-at"
	refreshed.ExpiresAt = time.Now().Add(time.Hour)
	p.updateCredential(id, &refreshed, revision+1, nil)
	store.siwcAgentChanged(a)
	require.Equal(t, "siwc_agents_disabled", a.RuntimeStatus())
	require.False(t, a.IsAvailable())
	p.mu.Lock()
	require.False(t, p.agents[0].settings.Enabled)
	p.agents[0].settings.Enabled = true
	p.mu.Unlock()
	store.siwcAgentChanged(a)
	require.Equal(t, "active", a.RuntimeStatus())
	require.True(t, a.IsAvailable())
}

func TestSIWCRuntimeUnavailableReasonsDoNotMasqueradeAsRefresh(t *testing.T) {
	now := time.Now()
	native := false
	newAccount := func() *Account {
		p := newSIWCAgentPool()
		p.agents = []*siwcAgent{{id: "a", settings: database.SIWCAgentSettings{Enabled: true}, credential: &SIWCCredentials{
			AccessToken: "at", ExpiresAt: now.Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"},
		}}}
		return &Account{UpstreamType: UpstreamSIWC, SIWCEnabled: true, CodexNative: &native, RefreshToken: "native-rt", Status: StatusReady, siwcAgents: p}
	}
	cases := []struct {
		name, want string
		change     func(*Account)
	}{
		{"disabled route", "siwc_route_disabled", func(a *Account) { a.SIWCEnabled = false }},
		{"disabled children", "siwc_agents_disabled", func(a *Account) { a.siwcAgents.agents[0].settings.Enabled = false }},
		{"cooling children", "siwc_agents_cooldown", func(a *Account) { a.siwcAgents.agents[0].cooldown = now.Add(time.Minute) }},
		{"revoked grant", "siwc_authorization_required", func(a *Account) { a.siwcAgents.agents[0].credential.ReauthorizationRequired = true }},
		{"missing scope", "siwc_authorization_required", func(a *Account) { a.siwcAgents.agents[0].credential.Scopes = nil }},
		{"missing grant", "siwc_authorization_required", func(a *Account) { a.siwcAgents = nil }},
		{"empty pool", "siwc_authorization_required", func(a *Account) { a.siwcAgents.agents = nil }},
		{"mixed failures", "siwc_unavailable", func(a *Account) {
			a.siwcAgents.agents[0].cooldown = now.Add(time.Minute)
			a.siwcAgents.agents = append(a.siwcAgents.agents, &siwcAgent{settings: database.SIWCAgentSettings{Enabled: true}})
		}},
		{"busy is not refreshing", "active", func(a *Account) { a.siwcAgents.agents[0].inflight = 100 }},
		{"parent error priority", "error", func(a *Account) { a.Status = StatusError; a.siwcAgents.agents[0].settings.Enabled = false }},
		{"parent usage cooldown priority", "usage_limited", func(a *Account) {
			a.Status = StatusCooldown
			a.CooldownUtil = now.Add(time.Hour)
			a.CooldownReason = SIWCUsageLimitCooldownReason
		}},
		{"native refresh independent", "refreshing", func(a *Account) { yes := true; a.SIWCEnabled = false; a.CodexNative = &yes }},
		{"native token available", "active", func(a *Account) {
			yes := true
			a.SIWCEnabled = false
			a.CodexNative = &yes
			a.AccessToken = "native-at"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newAccount()
			tc.change(a)
			require.Equal(t, tc.want, a.RuntimeStatus())
			if a.Status == StatusReady {
				a.Status, a.CooldownUtil = StatusCooldown, now.Add(-time.Minute)
				require.Equal(t, tc.want, a.RuntimeStatus(), "expired parent cooldown uses the same reason")
			}
		})
	}
}
