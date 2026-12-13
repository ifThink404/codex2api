package auth

import (
	"context"
	"errors"

	"github.com/codex2api/database"
	"github.com/codex2api/security"
)

// Published whole. An admitted request retains its original pointer, including
// when the administrator disables the policy before a retry.
type siwcOrderedRoutes struct {
	revision int64
	active   []database.SIWCRouteLine
}

func DefaultSIWCRouteOrder() database.SIWCRouteOrder {
	lines := []database.SIWCRouteLine{{ID: "primary", Enabled: true}}
	for _, id := range []string{"secondary", "tertiary"} {
		if route, ok := siwcEnvRouteForGroup(id); ok {
			lines = append(lines, database.SIWCRouteLine{ID: id, Name: route.Label, Enabled: true})
		}
	}
	return database.SIWCRouteOrder{Lines: lines}
}

func (s *Store) ReloadSIWCRouteOrder(ctx context.Context) error {
	o, err := s.db.SIWCRouteOrder(ctx)
	if err != nil {
		return err
	}
	return s.PublishSIWCRouteOrder(o)
}

// Publish an already committed revision, ignoring late outbox deliveries.
func (s *Store) PublishSIWCRouteOrder(o database.SIWCRouteOrder) error {
	if old := s.siwcRouteOrder.Load(); old != nil && old.revision >= o.Revision {
		return nil
	}
	next := &siwcOrderedRoutes{revision: o.Revision}
	if o.Enabled {
		for _, line := range o.Lines {
			if line.Enabled {
				next.active = append(next.active, line)
			}
		}
		if len(next.active) == 0 {
			return errors.New("enabled SIWC route order has no active lines")
		}
	}
	for {
		old := s.siwcRouteOrder.Load()
		if old != nil && old.revision >= next.revision {
			return nil
		}
		if s.siwcRouteOrder.CompareAndSwap(old, next) {
			return nil
		}
	}
}

func (o *siwcOrderedRoutes) line(index int) *database.SIWCRouteLine {
	if o == nil || len(o.active) == 0 || index < 0 {
		return nil
	}
	return &o.active[index%len(o.active)]
}

func LegacySIWCRouteID(index int) string { return siwcRouteGroup(index) }

// Built-in lines reference environment credentials by ID. A missing environment
// proxy after a restart is unavailable; an empty URL must never become direct.
func SIWCDedicatedLine(line database.SIWCRouteLine) LocalProxyRoute {
	if line.ID == "secondary" || line.ID == "tertiary" {
		if r, ok := siwcEnvRouteForGroup(line.ID); ok {
			if line.Name != "" {
				r.Label = line.Name
			}
			return r
		}
		return LocalProxyRoute{Enabled: true, Reason: "siwc_ordered_route", Label: line.Name}
	}
	// A missing or incorrect credential key yields unreadable ciphertext.
	// Do not pass it to a dialer or silently select the parent.
	route := LocalProxyRoute{Enabled: true, Manual: true, Reason: "siwc_ordered_route", Label: line.Name}
	if _, err := security.ParseProxyURL(line.URL); err == nil {
		route.Usable, route.URL = true, line.URL
	}
	return route
}

func (s *Store) orderedAgentRoutes(a *Account, parent string, line database.SIWCRouteLine) SIWCAgentProxyRoutes {
	if line.ID == "primary" {
		return s.siwcProxyRoutes(a, parent, 0, 0, "")
	}
	r := SIWCDedicatedLine(line)
	return SIWCAgentProxyRoutes{Normal: r, Local: r, ModelUsesNormal: s.ModelProxyEnabled()}
}

func (s *Store) ParentSIWCModelURL(a *Account) (string, error) {
	return s.siwcProxyRoutes(a, "", 0, 0, "").ModelURL()
}

// Use the live indices for loaded pools, including a pool that skipped invalid
// credentials. For a cold account the admin projection uses persisted order.
func (a *Account) SIWCRouteIndices() map[string]int {
	p := a.siwcPool()
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	indices := make(map[string]int, len(p.agents))
	for _, agent := range p.agents {
		indices[agent.id] = int(agent.routeIndex.Load())
	}
	return indices
}
