package auth

import (
	"context"
	"errors"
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
		return 0
	}
	if l := SIWCAgentFromContext(ctx); l != nil && l.agent != nil {
		return int(l.agent.routeIndex.Load())
	}
	p := a.siwcPool()
	if p == nil {
		return 0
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
	return 0
}

// Resolution uses the published proxy inventories, never SQL or credential
// parsing on a model request. A lease captures child bindings once; rebinding
// affects later requests and cannot redirect an active stream or token retry.
func (s *Store) ResolveSIWCAgentProxyRoutes(ctx context.Context, a *Account, parentProxy string) SIWCAgentProxyRoutes {
	if pinned, ok := SIWCAgentProxyRoutesFromContext(ctx); ok {
		return pinned
	}
	normalID, localID := a.SIWCAgentProxyIDs(ctx)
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
	// Odd-indexed agents keep every SIWC egress (inference, refresh, catalog and
	// maintenance) on the secondary route so one registration never mixes IPs.
	if secondary, ok := currentSIWCSecondaryProxyRoute(); ok && a.siwcAgentRouteIndex(ctx)%2 == 1 {
		r.Normal = secondary
		r.Local = secondary
	}
	return r
}
