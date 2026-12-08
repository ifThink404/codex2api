package proxy

import (
	"container/list"
	"time"
)

// Fixed diagnostic budget, independent of the configurable connection limit.
const siwcRecentReclaimLimit = 4096

func siwcWSIdleTimeout() time.Duration {
	return time.Duration(currentRuntimeSettings().SIWCWSIdleTimeoutSeconds) * time.Second
}

func siwcWSConnectionLimit() int {
	return currentRuntimeSettings().SIWCWSMaxConnections
}

// A smaller limit may temporarily leave active connections above the target.
// Do not interrupt them; each release retries trimming until the pool fits.
func (e *siwcExecutor) trimIdleConnectionsLocked(limit int) (retired siwcDetachedConnections) {
	for len(e.connections) > limit {
		p := e.reclaimOldestIdleLocked()
		if p == nil {
			break
		}
		retired.add(p)
	}
	return
}

type siwcConnectionReclaim struct {
	reason     string
	at         time.Time
	ageMS      int64
	closeCode  int
	connection *siwcRetiredConnectionDiagnostic
	element    *list.Element
}

// Prefer dead sockets, then sockets that have not completed a second request.
// Within each class retain the most recently used. An active/queued entry is
// never eligible, irrespective of its reuse history.
func siwcIdleReclaimPriority(p *siwcConnection) int {
	if !p.connected.Load() {
		return 0
	}
	if p.completedRequests.Load() < 2 {
		return 1
	}
	return 2
}

// Release times are assigned under e.mu, so appending in release order
// maintains oldest-first order within each class without per-release allocation.
type siwcIdleQueue struct{ first, last *siwcConnection }

func (e *siwcExecutor) linkIdleVictim(p *siwcConnection) {
	class := siwcIdleReclaimPriority(p)
	q := &e.idleByPriority[class]
	p.reclaimClass = uint8(class + 1)
	p.reclaimPrev = q.last
	if q.last == nil {
		q.first = p
	} else {
		q.last.reclaimNext = p
	}
	q.last = p
}

func (e *siwcExecutor) unlinkIdleVictim(p *siwcConnection) {
	if p.reclaimClass == 0 {
		return
	}
	q := &e.idleByPriority[p.reclaimClass-1]
	if p.reclaimPrev == nil {
		q.first = p.reclaimNext
	} else {
		p.reclaimPrev.reclaimNext = p.reclaimNext
	}
	if p.reclaimNext == nil {
		q.last = p.reclaimPrev
	} else {
		p.reclaimNext.reclaimPrev = p.reclaimPrev
	}
	p.reclaimPrev, p.reclaimNext, p.reclaimClass = nil, nil, 0
}

// An entry is unlinked before the first borrower or waiter takes ownership.
// Reader close notifications retire the matching physical connection.
func (e *siwcExecutor) reclaimOldestIdleLocked() *siwcConnection {
	for _, q := range e.idleByPriority {
		if p := q.first; p != nil {
			if p.connected.Load() && p.completedRequests.Load() < 2 {
				e.unreusedReclaims++
			}
			return e.removeLocked(p, "pool_capacity")
		}
	}
	return nil
}

func (e *siwcExecutor) reclaimClosedIdleSocket(p *siwcConnection, reader *siwcSocketReader) {
	var retired *siwcConnection
	e.mu.Lock()
	defer func() { e.mu.Unlock(); retired.closeDetached() }()
	if e.connections[p.key] != p || p.active != 0 || p.socketReader != reader {
		return
	}
	p.retireClosedWebsocket()
	e.closedReclaims++
	retired = e.removeLocked(p, p.connectionOrigin)
}

func (e *siwcExecutor) recordReclaimLocked(key, reason string) {
	switch reason {
	case "idle_timeout":
		e.idleReclaims++
	case "pool_capacity":
		e.capacityReclaims++
	}
	if e.recentReclaims == nil {
		e.recentReclaims = make(map[string]siwcConnectionReclaim)
	}
	// Bounded diagnostics contain hashed pool keys and fixed reasons only.
	previous := e.recentReclaims[key]
	if previous.element != nil {
		e.reclaimOrder.Remove(previous.element)
	}
	if _, exists := e.recentReclaims[key]; !exists && len(e.recentReclaims) >= siwcRecentReclaimLimit {
		oldest := e.reclaimOrder.Front()
		delete(e.recentReclaims, oldest.Value.(string))
		e.reclaimOrder.Remove(oldest)
	}
	e.recentReclaims[key] = siwcConnectionReclaim{reason: reason, at: time.Now(), element: e.reclaimOrder.PushBack(key)}
}

func (e *siwcExecutor) takeReclaimLocked(key string) (siwcConnectionReclaim, bool) {
	entry, ok := e.recentReclaims[key]
	if ok {
		delete(e.recentReclaims, key)
		if entry.element != nil {
			e.reclaimOrder.Remove(entry.element)
		}
		entry.element = nil
	}
	return entry, ok
}

func (e *siwcExecutor) scheduleIdleLocked(p *siwcConnection) *siwcConnection {
	if p.timer != nil {
		p.timer.Stop()
	}
	remaining := time.Until(p.idleSince.Add(siwcWSIdleTimeout()))
	if remaining <= 0 {
		return e.removeLocked(p, "idle_timeout")
	}
	p.timer = time.AfterFunc(remaining, func() {
		var retired *siwcConnection
		e.mu.Lock()
		if p.active == 0 && e.connections[p.key] == p {
			retired = e.scheduleIdleLocked(p)
		}
		e.mu.Unlock()
		retired.closeDetached()
	})
	return nil
}

func (e *siwcExecutor) rescheduleIdleConnections() {
	if e == nil {
		return
	}
	e.mu.Lock()
	retired := e.trimIdleConnectionsLocked(siwcWSConnectionLimit())
	for _, p := range e.connections {
		if p.active == 0 && !p.idleSince.IsZero() {
			retired.add(e.scheduleIdleLocked(p))
		}
	}
	e.mu.Unlock()
	retired.close()
}

type siwcDetachedConnections []*siwcConnection

func (ps *siwcDetachedConnections) add(p *siwcConnection) {
	if p != nil {
		*ps = append(*ps, p)
	}
}

func (ps siwcDetachedConnections) close() {
	for _, p := range ps {
		p.closeDetached()
	}
}

// Detached idle entries have no requests or waiters. Their lifetime is already
// canceled; joining the reader must not block an unrelated pool acquisition.
func (p *siwcConnection) closeDetached() {
	if p == nil {
		return
	}
	if p.socketReader != nil {
		p.socketReader.close()
	} else if p.conn != nil {
		_ = p.conn.CloseNow()
	}
}
