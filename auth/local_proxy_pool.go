package auth

import (
	"context"
	"time"

	"github.com/codex2api/database"
)

type LocalProxyRoute struct {
	health    *proxyProbeNode
	Enabled   bool   `json:"enabled"`
	URL       string `json:"url"`
	ProxyID   int64  `json:"proxy_id"`
	Label     string `json:"label"`
	LatencyMS int    `json:"latency_ms"`
	Usable    bool   `json:"usable"`
	Reason    string `json:"reason"`
	Manual    bool   `json:"manual"`
}

type localProxyPoolSnapshot struct {
	base       LocalProxyRoute
	routes     map[int64]LocalProxyRoute
	proxies    map[string]ProxyAuditLabel
	defaultURL string
}

func (a *Account) LocalProxyRoute() LocalProxyRoute {
	if a != nil {
		if route := a.localProxyRoute.Load(); route != nil {
			return *route
		}
	}
	return LocalProxyRoute{Usable: true, Reason: "local_pool_disabled"}
}

func (s *Store) LocalProxyRoute(accountID int64) LocalProxyRoute {
	if s != nil {
		if snapshot := s.localProxyPool.Load(); snapshot != nil {
			if route, ok := snapshot.routes[accountID]; ok {
				return route
			}
			return snapshot.base
		}
	}
	return LocalProxyRoute{Usable: true, Reason: "local_pool_disabled"}
}

func (s *Store) hydrateLocalProxyRoute(a *Account) {
	if a != nil {
		a.proxyRouteStore.Store(s)
		route := s.LocalProxyRoute(a.ID())
		a.localProxyRoute.Store(&route)
	}
}

func (s *Store) ReloadLocalProxyPool() error {
	return s.reloadLocalProxyPool(true)
}

// RefreshLocalProxyBindings publishes explicit binding changes without running
// automatic assignment, which would bypass a manual balance operation's cap.
func (s *Store) RefreshLocalProxyBindings() error {
	return s.reloadLocalProxyPool(false)
}

func (s *Store) reloadLocalProxyPool(reconcile bool) error {
	if s == nil || s.db == nil {
		return nil
	}
	s.localProxyReloadMu.Lock()
	defer s.localProxyReloadMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	enabled, err := s.db.LocalProxyPoolEnabled(ctx)
	if err != nil {
		return err
	}
	if enabled && reconcile {
		if err = s.db.ReconcileLocalProxyBindings(ctx); err != nil {
			return err
		}
	}
	rows, err := s.db.ListProxiesForPool(ctx, database.ProxyPoolLocal)
	if err != nil {
		return err
	}
	bindings, err := s.db.LocalProxyBindings(ctx)
	if err != nil {
		return err
	}
	base := LocalProxyRoute{Enabled: enabled, Usable: true, Reason: "local_pool_disabled"}
	if enabled {
		base.Reason = "local_pool_empty"
		if len(rows) > 0 {
			base.Reason = "local_pool_no_healthy_proxy"
		}
	}
	snapshot := &localProxyPoolSnapshot{base: base, routes: make(map[int64]LocalProxyRoute, len(bindings)), proxies: make(map[string]ProxyAuditLabel, len(rows))}
	s.proxyProbes.publish(database.ProxyPoolLocal, rows)
	byID := make(map[int64]*database.ProxyRow, len(rows))
	for _, p := range rows {
		byID[p.ID] = p
		snapshot.proxies[p.URL] = ProxyAuditLabel{ID: p.ID, Name: p.Label, Pool: database.ProxyPoolLocal}
		if snapshot.defaultURL == "" && p.Enabled && p.TestStatus != "error" {
			snapshot.defaultURL = p.URL
		}
	}
	if enabled && snapshot.defaultURL != "" {
		// An explicit balance can leave accounts unbound when its cap is full.
		// They connect directly; the pool itself is still healthy.
		base.Reason = "local_pool_unbound"
		snapshot.base = base
	}
	for id, binding := range bindings {
		route := base
		if p := byID[binding.ProxyID]; p != nil {
			route.ProxyID, route.Label, route.LatencyMS, route.Manual = p.ID, p.Label, p.TestLatencyMs, binding.Manual
			// Keep the configured binding for re-enable, but a disabled local
			// pool is an explicit direct route, including manually pinned rows.
			if enabled && p.Enabled && p.TestStatus != "error" {
				route.URL = p.URL
				route.Reason = "local_proxy"
			}
		}
		snapshot.routes[id] = route
	}
	s.localProxyPool.Store(snapshot)
	s.proxyUsageHealth.publish(database.ProxyPoolLocal, rows)
	if err := s.publishSIWCProxyPool(ctx, database.ProxyPoolLocal, rows); err != nil {
		return err
	}
	s.mu.RLock()
	accounts := append([]*Account(nil), s.accounts...)
	s.mu.RUnlock()
	for _, a := range accounts {
		s.hydrateLocalProxyRoute(a)
	}
	s.notifySchedulerAvailability()
	return nil
}

func LocalProxyURL(account *Account) string { return account.LocalProxyRoute().URL }

// ResolveRequestProxy protects an explicitly selected direct fallback from
// lower-level clients that restore the account's configured proxy for empty URLs.
func ResolveRequestProxy(account *Account, proxyURL string) string {
	if account != nil {
		if s := account.proxyRouteStore.Load(); s != nil &&
			(proxyURL == "" || proxyURL == account.GetProxyURL() || s.ManagedProxyUnavailable(proxyURL)) {
			return s.ResolveProxyForAccount(account)
		}
	}
	return proxyURL
}

// DefaultLocalProxyURL is for maintenance without an account (e.g. public model docs).
func (s *Store) DefaultLocalProxyURL() string {
	if s != nil {
		if snapshot := s.localProxyPool.Load(); snapshot != nil && snapshot.base.Enabled {
			return snapshot.defaultURL
		}
	}
	return ""
}
