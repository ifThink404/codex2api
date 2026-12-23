package auth

import "github.com/codex2api/database"

// Administrative list views need only the published pool switch, not the
// scheduler's account lock. Selection may be waiting on remote cooldown I/O.
func (s *Store) ProxyPoolEnabledSnapshot(pool string) bool {
	if s == nil {
		return false
	}
	if pool == database.ProxyPoolLocal {
		v := s.localProxyPool.Load()
		return v != nil && v.base.Enabled
	}
	return s.proxyPoolEnabledView.Load()
}
