package database

// takeUsageLogBatch transfers a private batch to a writer. The remaining queue
// stays protected by logMu and cannot mutate a batch already being persisted.
func (db *DB) takeUsageLogBatch(batchSize int) ([]usageLogEntry, int) {
	db.logMu.Lock()
	defer db.logMu.Unlock()
	if len(db.logBuf) == 0 {
		return nil, 0
	}
	db.logBufBackingCapacity = max(db.logBufBackingCapacity, cap(db.logBuf))
	take := min(len(db.logBuf), batchSize)
	batch := make([]usageLogEntry, take)
	copy(batch, db.logBuf[:take])
	remaining := len(db.logBuf) - take
	if remaining == 0 {
		db.logBuf = make([]usageLogEntry, 0, batchSize)
		db.logBufBackingCapacity = cap(db.logBuf)
	} else {
		// Move the head, not the backlog. Copying every remaining entry after
		// each small batch makes draining a burst quadratic in queued rows.
		// Clear consumed references so their diagnostic strings can be freed.
		clear(db.logBuf[:take])
		db.logBuf = db.logBuf[take:]
	}
	return batch, remaining
}
