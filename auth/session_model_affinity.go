package auth

import "time"

func (trace *SelectionTrace) hasSessionModelFilter() bool {
	if trace == nil {
		return false
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	return trace.sessionModelFilter != nil
}

func (trace *SelectionTrace) SetSessionModelFilter(filter AccountFilter) {
	if trace == nil {
		return
	}
	trace.mu.Lock()
	trace.sessionModelFilter = filter
	trace.mu.Unlock()
}

// SessionModelSupported inspects the constraint without marking a sticky
// denial. Failover must get a chance to replace an incompatible owner first.
func (trace *SelectionTrace) SessionModelSupported(account *Account) bool {
	if trace == nil || account == nil {
		return true
	}
	trace.mu.Lock()
	filter := trace.sessionModelFilter
	trace.mu.Unlock()
	return filter == nil || filter(account)
}

func (trace *SelectionTrace) CheckSessionModel(account *Account) bool {
	if trace.SessionModelSupported(account) {
		return true
	}
	trace.mu.Lock()
	trace.sessionModelDenied = true
	trace.mu.Unlock()
	trace.Bind(account.ID())
	trace.Reject("session_model_unavailable")
	return false
}

func (trace *SelectionTrace) SessionModelDenied() bool {
	if trace == nil {
		return false
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	return trace.sessionModelDenied
}

func (store *Store) LiveSessionAccountID(key string, now time.Time) (int64, bool) {
	if store == nil {
		return 0, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	if accountID, found := store.AccountSessionAccountID(key, now); found {
		return accountID, true
	}
	key, _ = RelatedSessionRootKey(key)
	store.sessionMu.RLock()
	binding, found := store.sessionBindings[key]
	store.sessionMu.RUnlock()
	if found && binding.accountID > 0 && binding.expiresAt.After(now) {
		return binding.accountID, true
	}
	// An expired local hint cannot establish ownership or hide a live
	// shared binding refreshed by another instance. Do not clear either.
	binding, found = store.getCachedSessionAffinity(key)
	if found && binding.expiresAt.After(now) {
		return binding.accountID, true
	}
	return 0, false
}
