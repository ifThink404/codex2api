package auth

import "time"

// Admin display only, called under a.mu after dispatch credentials were found
// unavailable. A saved native RT is not evidence of an ongoing SIWC refresh.
// Do not change scheduler eligibility or enable grants while reporting status.
func (a *Account) siwcUnavailableRuntimeStatusLocked(now time.Time) string {
	if !a.isSIWCLocked() {
		return ""
	}
	if !a.SIWCEnabled {
		native := !a.CodexBPS
		if a.CodexNative != nil {
			native = *a.CodexNative
		}
		if native || a.CodexBPS {
			return "" // Preserve independent native OAuth refresh status.
		}
		return "siwc_route_disabled"
	}
	p := a.siwcAgents
	if p == nil {
		return "siwc_authorization_required"
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	enabled, cooling, unauthorized := 0, 0, 0
	for _, child := range p.agents {
		if !child.settings.Enabled || child.deleting {
			continue
		}
		enabled++
		if child.credential == nil || !child.credential.PlanUsageEnabled() || child.credential.ReauthorizationRequired {
			unauthorized++
		} else if !child.credential.usableAt(now) {
			continue // Expired credentials are unavailable, not inference cooldown.
		} else if now.Before(child.cooldown) {
			cooling++
		}
	}
	switch {
	case len(p.agents) == 0:
		return "siwc_authorization_required"
	case enabled == 0:
		return "siwc_agents_disabled"
	case cooling == enabled:
		return "siwc_agents_cooldown"
	case unauthorized == enabled:
		return "siwc_authorization_required"
	default:
		return "siwc_unavailable"
	}
}
