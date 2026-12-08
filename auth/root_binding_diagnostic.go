package auth

import "time"

// Local evidence only, captured once at the wait failure boundary. This does
// not refresh expired affinity or add cache/database queries to the hot path.
func (s *Store) RootBindingDiagnostic(key string, now time.Time) (int64, string) {
	if s == nil || key == "" {
		return 0, "missing"
	}
	s.sessionMu.RLock()
	binding, found := s.sessionBindings[key]
	s.sessionMu.RUnlock()
	if !found {
		return 0, "missing"
	}
	if !binding.expiresAt.After(now) {
		return binding.accountID, "expired"
	}
	return binding.accountID, "active"
}
