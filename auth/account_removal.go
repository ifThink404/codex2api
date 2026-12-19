package auth

// Fence stale scheduler snapshots, child waiters and completion callbacks before
// removing the pointer from the store. Already-running streams can finish, but
// they cannot admit another request or reinsert the account when they finish.
func (a *Account) retireFromStore() {
	a.removed.Store(true)
	a.stopSIWCWarmupTimers()
	if pool := a.siwcPool(); pool != nil {
		pool.mu.Lock()
		pool.signalLocked()
		pool.mu.Unlock()
	}
}
