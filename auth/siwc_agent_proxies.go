package auth

import (
	"context"
	"errors"
	"time"
)

type siwcAgentProxyRoutesKey struct{}

// SIWCAgentTransportScope returns the selected SIWC registration ID for
// connection-pool isolation. Agents sharing one egress URL (such as
// SIWC_SECONDARY_PROXY_URL) must not multiplex every account's streams onto a
// single HTTP/2 connection. The registration ID is not a credential.
func SIWCAgentTransportScope(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if l := SIWCAgentFromContext(ctx); l != nil {
		if l.RegistrationID != "" {
			return l.RegistrationID
		}
		if l.agent != nil {
			return l.agent.id
		}
	}
	id, _ := ctx.Value(siwcRegistrationKey{}).(string)
	return id
}

// URLs stay in process memory. Public diagnostics only carry proxy identifiers
// through the existing transport observer; they must never serialize this type.
type SIWCAgentProxyRoutes struct {
	Normal          LocalProxyRoute
	Local           LocalProxyRoute
	ModelUsesNormal bool
}

func WithSIWCAgentProxyRoutes(ctx context.Context, routes SIWCAgentProxyRoutes) context.Context {
	return context.WithValue(ctx, siwcAgentProxyRoutesKey{}, routes)
}
func SIWCAgentProxyRoutesFromContext(ctx context.Context) (SIWCAgentProxyRoutes, bool) {
	r, ok := ctx.Value(siwcAgentProxyRoutesKey{}).(SIWCAgentProxyRoutes)
	return r, ok
}
func (r SIWCAgentProxyRoutes) selectURL(normal bool) (string, error) {
	route := r.Local
	if normal {
		route = r.Normal
	}
	if !route.available() {
		return "", errors.New("子授权绑定的出口不可用，请检查代理状态或重新绑定")
	}
	return route.URL, nil
}
func (r SIWCAgentProxyRoutes) UsesSecondary() bool { return r.Normal.Reason == "siwc_secondary_route" }
func (r SIWCAgentProxyRoutes) UsesEnvRoute() bool {
	return r.Normal.Reason == "siwc_secondary_route" || r.Normal.Reason == "siwc_tertiary_route" || r.Normal.Reason == "siwc_ordered_route"
}
func (r SIWCAgentProxyRoutes) ModelURL() (string, error) { return r.selectURL(r.ModelUsesNormal) }
func (r SIWCAgentProxyRoutes) PurposeURL(purpose ProxyPurpose) (string, error) {
	return r.selectURL(PurposeProxyEnabled(purpose))
}

func (a *Account) SIWCAgentProxyIDs(ctx context.Context) (int64, int64) {
	if l := SIWCAgentFromContext(ctx); l != nil {
		return l.proxyID, l.localProxyID
	}
	if a == nil {
		return 0, 0
	}
	store := a.proxyRouteStore.Load()
	if store == nil {
		return 0, 0
	}
	id, _ := ctx.Value(siwcRegistrationKey{}).(string)
	if id == "" {
		a.mu.RLock()
		id = a.SIWCRegistrationID
		a.mu.RUnlock()
	}
	if p := a.siwcPool(); p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, child := range p.agents {
			if child.id == id {
				// Maintenance has no session; use the first available exit.
				return store.siwcProxyPool.Load().selectExit(child.settings.ProxyID, child.settings.ProxyIDs, 0, nil, 0),
					store.siwcLocalProxyPool.Load().selectExit(child.settings.LocalProxyID, child.settings.LocalProxyIDs, 0, nil, 0)
			}
		}
	}
	return 0, 0
}

func (a *Account) siwcAgentRouteIndex(ctx context.Context) int {
	if a == nil {
		return -1
	}
	if l := SIWCAgentFromContext(ctx); l != nil && l.agent != nil {
		return l.routeIndex
	}
	p := a.siwcPool()
	if p == nil {
		return -1
	}
	id, _ := ctx.Value(siwcRegistrationKey{}).(string)
	if id == "" {
		a.mu.RLock()
		id = a.SIWCRegistrationID
		a.mu.RUnlock()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, child := range p.agents {
		if child.id == id {
			return int(child.routeIndex.Load())
		}
	}
	return -1
}

// Resolution uses the published proxy inventories, never SQL or credential
// parsing on a model request. A lease captures child bindings once; rebinding
// affects later requests and cannot redirect an active stream or token retry.
func (s *Store) ResolveSIWCAgentProxyRoutes(ctx context.Context, a *Account, parentProxy string) SIWCAgentProxyRoutes {
	if pinned, ok := SIWCAgentProxyRoutesFromContext(ctx); ok {
		return pinned
	}
	index := a.siwcAgentRouteIndex(ctx)
	plan := s.siwcRouteOrder.Load()
	if lease := SIWCAgentFromContext(ctx); lease != nil && lease.agent != nil {
		plan = lease.routeOrder
	}
	if line := plan.line(index); line != nil {
		return s.orderedAgentRoutes(a, parentProxy, *line)
	}
	if route, ok := siwcEnvRouteForIndex(index); ok {
		return SIWCAgentProxyRoutes{Normal: route, Local: route, ModelUsesNormal: s.ModelProxyEnabled()}
	}
	normalID, localID := a.SIWCAgentProxyIDs(ctx)
	return s.siwcProxyRoutes(a, parentProxy, normalID, localID, "")
}

func (s *Store) siwcProxyRoutes(a *Account, parentProxy string, normalID, localID int64, group string) SIWCAgentProxyRoutes {
	if route, ok := siwcEnvRouteForGroup(group); ok {
		return SIWCAgentProxyRoutes{Normal: route, Local: route, ModelUsesNormal: s.ModelProxyEnabled()}
	}
	if normalID == 0 {
		parentProxy = ResolveRequestProxy(a, parentProxy)
	}
	r := SIWCAgentProxyRoutes{Normal: LocalProxyRoute{URL: parentProxy, Usable: true}, Local: a.LocalProxyRoute(), ModelUsesNormal: s.ModelProxyEnabled()}
	if normalID > 0 {
		r.Normal = s.siwcProxyPool.Load().route(normalID)
	}
	if localID > 0 {
		r.Local = s.siwcLocalProxyPool.Load().route(localID)
	}
	return r
}

// SIWCModelEgress is the inference route policy shown to administrators.
// A multi-exit group has no single destination until a session selects one.
type SIWCModelEgress struct {
	Connection *SIWCConnectionStats `json:"connection,omitempty"`
	Kind       string               `json:"kind"`
	Label      string               `json:"label,omitempty"`
	Country    string               `json:"country,omitempty"`
	Region     string               `json:"region,omitempty"`
}

func (s *Store) DescribeSIWCModelEgress(a *Account, agent SIWCAgentSnapshot) *SIWCModelEgress {
	var routes SIWCAgentProxyRoutes
	if agent.orderedLine != nil {
		routes = s.orderedAgentRoutes(a, "", *agent.orderedLine)
	} else {
		normalID := s.siwcProxyPool.Load().selectExit(agent.ProxyID, agent.ProxyIDs, 0, nil, 0)
		localID := s.siwcLocalProxyPool.Load().selectExit(agent.LocalProxyID, agent.LocalProxyIDs, 0, nil, 0)
		routes = s.siwcProxyRoutes(a, "", normalID, localID, agent.RouteGroup)
	}
	route, manual, group := routes.Normal, agent.ProxyID, agent.ProxyIDs
	if !routes.ModelUsesNormal {
		route, manual, group = routes.Local, agent.LocalProxyID, agent.LocalProxyIDs
	}
	if !route.available() {
		return &SIWCModelEgress{Kind: "unavailable"}
	}
	if route.URL == "" {
		return &SIWCModelEgress{Kind: "direct"}
	}
	if manual == 0 && len(group) > 1 && (route.Reason == "agent_proxy" || route.Reason == "agent_local_proxy") {
		return &SIWCModelEgress{Kind: "pool"}
	}
	label := route.Label
	if label == "" {
		if audit := s.ProxyAuditForURL(route.URL); audit.ID > 0 && audit.Name != "proxy" {
			label = audit.Name
		}
	}
	location := s.ProxyLocation(route.URL)
	return &SIWCModelEgress{Kind: "proxy", Label: label, Country: location.Country, Region: location.Region, Connection: s.siwcConnectionHealth(route.URL, false).snapshot(time.Now())}
}

// SIWCIncidentRouteGroup identifies the configured line of a known grant at
// audit time. Actual egress is recorded separately by the transport observer.
func (a *Account) SIWCIncidentRouteGroup(id string) string {
	if id == "" {
		return ""
	}
	pool := a.siwcPool()
	if pool == nil {
		return ""
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	for _, child := range pool.agents {
		if child.id == id {
			index := int(child.routeIndex.Load())
			if store := a.proxyRouteStore.Load(); store != nil {
				if line := store.siwcRouteOrder.Load().line(index); line != nil {
					return line.ID
				}
			}
			if SIWCMultiRouteEnabled() {
				return siwcRouteGroup(index)
			}
			return ""
		}
	}
	return ""
}
