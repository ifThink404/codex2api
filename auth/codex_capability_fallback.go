package auth

import (
	"strings"
	"time"

	"github.com/codex2api/database"
)

const CodexCapabilityFallbackEnabledCredentialKey = "codex_capability_fallback_enabled"

func (a *Account) codexNativeCapabilityAllowedLocked() bool {
	if a.isRelayStyleLocked() {
		return false
	}
	kind := strings.ToLower(strings.TrimSpace(a.UpstreamType))
	if kind != "" && kind != "codex" && kind != UpstreamSIWC {
		return false
	}
	if !a.SIWCEnabled || !a.CodexCapabilityFallbackEnabled {
		return false
	}
	if NormalizePlanType(a.PlanType) != "promax" {
		return false
	}
	return a.AccessToken != "" || a.RefreshToken != "" || a.SessionToken != ""
}

// CodexNativeCapabilityAllowed reports whether this dual-credential ProMax
// refund account may serve gpt-6.3-astra audio/persistent requests on the
// native Codex endpoint. Ordinary traffic still follows UsesSIWCInference.
func (a *Account) CodexNativeCapabilityAllowed() bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.codexNativeCapabilityAllowedLocked()
}

func (a *Account) nativeCapabilityCooldownActiveLocked(now time.Time) bool {
	return !a.nativeCapabilityCooldownUntil.IsZero() && a.nativeCapabilityCooldownUntil.After(now)
}

func (a *Account) codexNativeCapabilityEligibleLocked(now time.Time) bool {
	if !a.codexNativeCapabilityAllowedLocked() {
		return false
	}
	if a.nativeCapabilityCooldownActiveLocked(now) {
		return false
	}
	if a.UsagePercent7dValid && a.UsagePercent7d >= 100 && (a.Reset7dAt.IsZero() || a.Reset7dAt.After(now)) {
		return false
	}
	return true
}

// CodexNativeCapabilityEligible additionally skips accounts with an exhausted
// native 7d window or an active native-capability-only cooldown.
func (a *Account) CodexNativeCapabilityEligible(now time.Time) bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.codexNativeCapabilityEligibleLocked(now)
}

func (a *Account) IsNativeCapabilityRateLimited(now time.Time) bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.nativeCapabilityCooldownActiveLocked(now)
}

func (a *Account) NativeCapabilityCooldownSnapshot() (time.Time, string) {
	if a == nil {
		return time.Time{}, ""
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.nativeCapabilityCooldownActiveLocked(time.Now()) {
		return time.Time{}, ""
	}
	return a.nativeCapabilityCooldownUntil, a.nativeCapabilityCooldownReason
}

// MarkNativeCapabilityCooldown cools only the native capability route. It never
// mutates Status, CooldownUntil, HealthTier or SIWC scheduling.
func (s *Store) MarkNativeCapabilityCooldown(acc *Account, duration time.Duration, reason string) time.Time {
	if acc == nil {
		return time.Time{}
	}
	until := time.Now().Add(duration)
	if duration <= 0 {
		until = time.Now().Add(time.Minute)
	}
	return s.MarkNativeCapabilityCooldownUntil(acc, until, reason)
}

func (s *Store) MarkNativeCapabilityCooldownUntil(acc *Account, until time.Time, reason string) time.Time {
	if acc == nil {
		return time.Time{}
	}
	acc.mu.Lock()
	defer acc.mu.Unlock()
	if until.After(acc.nativeCapabilityCooldownUntil) {
		acc.nativeCapabilityCooldownUntil = until
		acc.nativeCapabilityCooldownReason = strings.TrimSpace(reason)
	}
	return acc.nativeCapabilityCooldownUntil
}

func (s *Store) ClearNativeCapabilityCooldown(acc *Account) {
	if acc == nil {
		return
	}
	acc.mu.Lock()
	acc.nativeCapabilityCooldownUntil = time.Time{}
	acc.nativeCapabilityCooldownReason = ""
	acc.mu.Unlock()
}

func (s *Store) ApplyAccountCodexCapabilityFallback(id int64, enabled database.OptionalBool) {
	a := s.FindByID(id)
	if a == nil {
		return
	}
	a.mu.Lock()
	if enabled.Set {
		a.CodexCapabilityFallbackEnabled = enabled.Value
		if !enabled.Value {
			a.nativeCapabilityCooldownUntil = time.Time{}
			a.nativeCapabilityCooldownReason = ""
		}
	}
	a.mu.Unlock()
}
