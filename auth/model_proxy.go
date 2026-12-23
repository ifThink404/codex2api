package auth

// ModelProxyEnabled controls inference only; maintenance and authorization
// continue to resolve the account/group/pool/global proxy through the original API.
func (s *Store) ModelProxyEnabled() bool {
	return s == nil || !s.modelProxyDisabled.Load()
}

func (s *Store) SetModelProxyEnabled(enabled bool) {
	if s != nil && s.modelProxyDisabled.Swap(!enabled) != !enabled {
		s.notifySchedulerAvailability()
	}
}

func (s *Store) ResolveUsableModelProxyForAccount(account *Account) (string, bool) {
	if s == nil || account == nil {
		return "", false
	}
	if !s.ModelProxyEnabled() {
		route := account.LocalProxyRoute()
		return route.URL, route.Usable
	}
	return s.ResolveUsableProxyForAccount(account)
}
