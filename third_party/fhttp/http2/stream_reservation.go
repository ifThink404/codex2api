package http2

import (
	"io"
	"math"
	"time"

	http "github.com/bogdanfinn/fhttp"
)

// A TLS peer that closes or never sends SETTINGS has failed connection setup.
// Return that failure to the dialing request without retrying a stale pool marker.
func (cc *ClientConn) awaitInitialSettings() error {
	var deadline <-chan time.Time
	if d := cc.t.t1.TLSHandshakeTimeout; d > 0 {
		timer := time.NewTimer(d)
		defer timer.Stop()
		deadline = timer.C
	}
	select {
	case <-cc.firstSettings:
		return nil
	case <-cc.readerDone:
		if cc.readerErr != nil && cc.readerErr != io.EOF {
			return cc.readerErr
		}
		return io.ErrUnexpectedEOF
	case <-deadline:
		return &httpError{msg: "http2: timeout awaiting initial SETTINGS", timeout: true}
	}
}

// At most one dial leader per connect method waits here. Other requests
// try the warm pool without waiting, then queue at the HTTP/1 dial boundary.
func (p *clientConnPool) reserveStream(req *http.Request, addr string, wait bool) (*ClientConn, error) {
	for {
		p.mu.Lock()
		live, positiveLimit := 0, false
		for _, cc := range p.conns[addr] {
			cc.mu.Lock()
			if cc.usableForReservationLocked() {
				live++
				if cc.maxConcurrentStreams > 0 {
					positiveLimit = true
					if cc.hasStreamSlotLocked() {
						cc.reserved++
						cc.mu.Unlock()
						p.mu.Unlock()
						if !wait {
							traceGetConn(req, addr)
						}
						return cc, nil
					}
				}
			}
			cc.mu.Unlock()
		}
		limit := p.t.t1.MaxConnsPerHost
		atLimit := live > 0 && (p.t.StrictMaxConcurrentStreams || limit > 0 && live >= limit || !positiveLimit)
		if !wait || !atLimit {
			p.mu.Unlock()
			return nil, ErrNoCachedConn
		}
		change := p.streamChanges[addr]
		if change == nil {
			change = &streamChange{ready: make(chan struct{})}
			if p.streamChanges == nil {
				p.streamChanges = make(map[string]*streamChange)
			}
			p.streamChanges[addr] = change
		}
		change.users++
		p.streamWaiters.Add(1)
		p.mu.Unlock()

		var err error
		select {
		case <-change.ready:
		case <-req.Context().Done():
			err = req.Context().Err()
		case <-req.Cancel:
			err = errRequestCanceled
		}

		p.mu.Lock()
		change.users--
		p.streamWaiters.Add(-1)
		if change.users == 0 && p.streamChanges[addr] == change {
			delete(p.streamChanges, addr)
		}
		p.mu.Unlock()
		if err != nil {
			return nil, err
		}
	}
}

type streamChange struct {
	ready chan struct{}
	users int
}

func (p *clientConnPool) signalStreamChangeLocked(key string) {
	if change := p.streamChanges[key]; change != nil {
		delete(p.streamChanges, key)
		close(change.ready)
	}
}

func (cc *ClientConn) signalStreamChange() {
	pool, ok := cc.t.ConnPool.(noDialClientConnPool)
	if !ok || pool.streamWaiters.Load() == 0 {
		return
	}
	pool.mu.Lock()
	for _, key := range pool.keys[cc] {
		pool.signalStreamChangeLocked(key)
	}
	pool.mu.Unlock()
}

func (cc *ClientConn) usableForReservationLocked() bool {
	return !cc.closed && !cc.closing && cc.goAway == nil && !cc.tooIdleLocked() &&
		(!cc.singleUse || cc.nextStreamID == 1 && cc.reserved == 0) &&
		int64(cc.nextStreamID)+2*int64(cc.reserved+cc.pendingRequests) < math.MaxInt32
}

func (cc *ClientConn) hasStreamSlotLocked() bool {
	return int64(len(cc.streams))+int64(cc.reserved) < int64(cc.maxConcurrentStreams)
}

func (cc *ClientConn) releaseUnusedReservation() {
	cc.mu.Lock()
	cc.reserved--
	cc.resetIdleAfterReservationLocked()
	cc.mu.Unlock()
	cc.signalStreamChange()
}

func (cc *ClientConn) resetIdleAfterReservationLocked() {
	if cc.reserved == 0 && len(cc.streams) == 0 && cc.idleTimer != nil && !cc.closed {
		cc.idleTimer.Reset(cc.idleTimeout)
	}
}
