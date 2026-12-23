package auth

// AccountPriorityUIOnly reports whether only the admin web UI may change an
// account's scheduler priority. Priority fields from other API callers are
// then ignored, so an external tool cannot override the operator's layering.
func (s *Store) AccountPriorityUIOnly() bool {
	return s != nil && s.accountPriorityUIOnly.Load()
}

func (s *Store) SetAccountPriorityUIOnly(enabled bool) {
	if s != nil {
		s.accountPriorityUIOnly.Store(enabled)
	}
}
