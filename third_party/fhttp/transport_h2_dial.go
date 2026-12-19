package http

// The callback runs after the HTTP/2 pool reserves a stream, before writing
// headers or waiting for a response. A pool miss never consumes the body.
type reservingH2RoundTripper interface {
	RoundTripWithReservation(*Request, func()) (*Response, error)
}

type h2DialGroup struct {
	permit chan struct{}
	http1  chan struct{}
	users  int // protected by Transport.h2DialMu
}

type h2DialTurn struct {
	t     *Transport
	key   connectMethodKey
	group *h2DialGroup
}

func (t *Transport) takeH2DialTurn(req *Request, key connectMethodKey) (*h2DialTurn, error) {
	t.h2DialMu.Lock()
	group := t.h2Dials[key]
	if group == nil {
		group = &h2DialGroup{permit: make(chan struct{}, 1), http1: make(chan struct{})}
		if t.h2Dials == nil {
			t.h2Dials = make(map[connectMethodKey]*h2DialGroup)
		}
		t.h2Dials[key] = group
	}
	group.users++
	t.h2DialMu.Unlock()

	var err error
	select {
	case group.permit <- struct{}{}:
		select {
		case <-group.http1:
			<-group.permit
		default:
			return &h2DialTurn{t: t, key: key, group: group}, nil
		}
	case <-group.http1:
	case <-req.Context().Done():
		err = req.Context().Err()
	case <-req.Cancel:
		err = errRequestCanceledConn
	}
	t.leaveH2DialGroup(key, group)
	return nil, err
}

func (t *Transport) leaveH2DialGroup(key connectMethodKey, group *h2DialGroup) {
	t.h2DialMu.Lock()
	group.users--
	if group.users == 0 {
		delete(t.h2Dials, key)
	}
	t.h2DialMu.Unlock()
}

// Only the owning RoundTrip calls these methods, synchronously.
func (turn *h2DialTurn) release() {
	if turn == nil || turn.group == nil {
		return
	}
	group := turn.group
	turn.group = nil
	<-group.permit
	turn.t.leaveH2DialGroup(turn.key, group)
}

func (turn *h2DialTurn) negotiatedHTTP1() {
	if turn != nil && turn.group != nil {
		close(turn.group.http1)
		turn.release()
	}
}
