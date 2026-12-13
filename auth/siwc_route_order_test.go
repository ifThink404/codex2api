package auth

import (
	"fmt"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestOrderedAgentRoutesUseSavedOrderAcrossModelAndRefresh(t *testing.T) {
	useTestRouteProxies(t, testSecondaryProxyURL, "")
	s, a := agentStoreFixture(t, 5, 5, 5, 5, 5)
	ctx := t.Context()
	order := database.SIWCRouteOrder{Enabled: true, Lines: []database.SIWCRouteLine{
		{ID: "primary", Enabled: true}, {ID: "secondary", Enabled: true}, {ID: "line-jp", Name: "Japan", Enabled: true, URL: "socks5://jp.test:31081"}, {ID: "line-us", Enabled: true, URL: "http://us.test:8080"}}}
	const parent = "http://parent.test:8080"
	store := func() {
		require.NoError(t, s.db.SaveSIWCRouteOrder(ctx, order))
		order.Revision++
		require.NoError(t, s.ReloadSIWCRouteOrder(ctx))
	}
	route := func(i int) SIWCAgentProxyRoutes {
		return s.ResolveSIWCAgentProxyRoutes(WithSIWCRegistration(ctx, fmt.Sprintf("agent-%d", i)), a, parent)
	}
	verify := func(want []string) {
		t.Helper()
		for i, url := range want {
			r := route(i)
			model, err := r.ModelURL()
			require.NoError(t, err)
			require.Equal(t, url, model)
			maintenance, err := r.PurposeURL(ProxySIWCRefresh)
			require.NoError(t, err)
			require.Equal(t, url, maintenance)
		}
	}
	store()
	verify([]string{parent, testSecondaryProxyURL, "socks5://jp.test:31081", "http://us.test:8080", parent})
	lease, err := s.AcquireSIWCAgent(WithSIWCRegistration(ctx, "agent-0"), a, "u", "s", "", "model")
	require.NoError(t, err)
	defer lease.Close()
	order.Lines[0], order.Lines[2] = order.Lines[2], order.Lines[0]
	order.Lines[1].Enabled = false
	store()
	verify([]string{"socks5://jp.test:31081", parent, "http://us.test:8080", "socks5://jp.test:31081", parent})
	pinned := s.ResolveSIWCAgentProxyRoutes(WithSIWCAgentLease(ctx, lease), a, parent)
	model, err := pinned.ModelURL()
	require.NoError(t, err)
	require.Equal(t, parent, model)
	rows, _ := a.SIWCAgentSnapshots()
	require.True(t, rows[0].OrderedRoute)
	require.Equal(t, "Japan", s.DescribeSIWCModelEgress(a, rows[0]).Label)
	require.Equal(t, "line-jp", a.SIWCIncidentRouteGroup("agent-0"))
	other := NewStore(s.db, nil, &database.SystemSettings{})
	defer other.Stop()
	require.NoError(t, other.ReloadSIWCRouteOrder(ctx))
	require.Equal(t, "line-jp", other.siwcRouteOrder.Load().line(0).ID)
	order.Enabled = false
	store()
	verify([]string{parent, testSecondaryProxyURL, parent, testSecondaryProxyURL, parent})
	saved, err := s.db.SIWCRouteOrder(ctx)
	require.NoError(t, err)
	require.Equal(t, order, saved)
}

func TestOrderedAgentUnreadableURLNeverFallsBack(t *testing.T) {
	s, a := agentStoreFixture(t, 2)
	line := database.SIWCRouteLine{ID: "line-x", Enabled: true, URL: "enc:v1:unreadable"}
	require.NoError(t, s.PublishSIWCRouteOrder(database.SIWCRouteOrder{Enabled: true, Revision: 1, Lines: []database.SIWCRouteLine{line}}))
	routes := s.ResolveSIWCAgentProxyRoutes(WithSIWCRegistration(t.Context(), "agent-0"), a, "http://parent.invalid:8080")
	url, err := routes.ModelURL()
	require.Error(t, err)
	require.Empty(t, url)
	url, err = routes.PurposeURL(ProxySIWCRefresh)
	require.Error(t, err)
	require.Empty(t, url)
}
