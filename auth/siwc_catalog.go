package auth

import (
	"slices"
	"sort"
	"strings"
)

// Discovery uses durable grants, not execution capacity or temporary cooldowns.
// A busy registration must not make a downstream channel lose its model list.
func (a *siwcAgent) modelCatalogEligible() bool {
	return a != nil && !a.deleting && a.settings.Enabled && a.credential != nil &&
		a.credential.PlanUsageEnabled() && !a.credential.ReauthorizationRequired
}

// The caller holds a.mu. Keep the account -> child-pool lock order.
func (a *Account) siwcCatalogReadyLocked() bool {
	if a.siwcTestAuthorizationError != "" {
		return false
	}
	if a.siwcAgents == nil {
		return a.siwcReadyLocked()
	}
	a.siwcAgents.mu.Lock()
	defer a.siwcAgents.mu.Unlock()
	for _, child := range a.siwcAgents.agents {
		if child.modelCatalogEligible() {
			return true
		}
	}
	return false
}

// SIWCCatalogModels returns the union of enabled registrations' synchronized
// catalogs, narrowed by their model scopes and the parent's model/route scopes.
// It never refreshes credentials or acquires a request/connection lease.
func (a *Account) SIWCCatalogModels() []string {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.isSIWCLocked() || !a.SIWCEnabled {
		return nil
	}
	models := make(map[string]string)
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || strings.ContainsAny(id, "*?\r\n\t ") || !routeModelMatches(a.SIWCModels, id) {
			return
		}
		// Main-turn account selection also enforces the parent Models whitelist.
		if len(a.Models) > 0 && !slices.ContainsFunc(a.Models, func(allowed string) bool {
			return strings.EqualFold(strings.TrimSpace(allowed), id)
		}) {
			return
		}
		key := strings.ToLower(id)
		if previous, ok := models[key]; !ok || id < previous {
			models[key] = id
		}
	}
	if a.siwcAgents == nil {
		if a.siwcReadyLocked() {
			for _, id := range a.Models {
				add(id)
			}
		}
	} else {
		a.siwcAgents.mu.Lock()
		defer a.siwcAgents.mu.Unlock()
		for _, child := range a.siwcAgents.agents {
			if !child.modelCatalogEligible() {
				continue
			}
			catalog := child.settings.Catalog
			// Preserve legacy discovery until this registration has a catalog.
			// A synchronized empty catalog is authoritative and must stay empty.
			if child.settings.CatalogAt == "" && len(catalog) == 0 {
				catalog = a.Models
			}
			for _, id := range catalog {
				if child.supports(id) {
					add(id)
				}
			}
		}
	}
	result := make([]string, 0, len(models))
	for _, id := range models {
		result = append(result, id)
	}
	sort.Strings(result)
	return result
}
