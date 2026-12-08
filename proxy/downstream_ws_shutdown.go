package proxy

import (
	"context"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

// net/http.Shutdown does not own upgraded sockets. Keep their lifetimes
// separate from the SW pool and its business-idle timeout.
type downstreamWSRegistry struct {
	mu       sync.Mutex
	sockets  map[*downstreamWS]bool // true while servicing a client turn
	draining bool
	done     chan struct{}
}

type downstreamWS struct {
	registry *downstreamWSRegistry
	conn     *websocket.Conn
	cancel   context.CancelFunc
}

func (r *downstreamWSRegistry) register(c *gin.Context, conn *websocket.Conn) *downstreamWS {
	ctx, cancel := context.WithCancel(c.Request.Context())
	s := &downstreamWS{registry: r, conn: conn, cancel: cancel}
	r.mu.Lock()
	if r.draining {
		r.mu.Unlock()
		s.close(true)
		return nil
	}
	if r.sockets == nil {
		r.sockets = make(map[*downstreamWS]bool)
	}
	r.sockets[s] = false
	r.mu.Unlock()
	c.Request = c.Request.WithContext(ctx)
	return s
}

func (s *downstreamWS) startTurn() bool {
	r := s.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.draining {
		return false
	}
	r.sockets[s] = true
	return true
}

func (s *downstreamWS) endTurn() bool {
	r := s.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sockets[s] = false
	return !r.draining
}

func (s *downstreamWS) close(goingAway bool) {
	s.cancel()
	if goingAway {
		frame := websocket.FormatCloseMessage(websocket.CloseGoingAway, "server shutting down")
		_ = s.conn.WriteControl(websocket.CloseMessage, frame, time.Now().Add(100*time.Millisecond))
	}
	_ = s.conn.Close()
}

// Close the socket before joining its reader. Unregister only after all
// per-turn accounting and the reader have completed.
func (s *downstreamWS) finish(readerDone <-chan struct{}) {
	r := s.registry
	r.mu.Lock()
	draining := r.draining
	r.mu.Unlock()
	s.close(draining)
	if readerDone != nil {
		<-readerDone
	}
	r.mu.Lock()
	delete(r.sockets, s)
	if r.draining && len(r.sockets) == 0 && r.done != nil {
		close(r.done)
		r.done = nil
	}
	r.mu.Unlock()
}

// BeginWebSocketShutdown stops admitting turns and wakes idle clients while
// allowing in-flight turns to deliver their terminal events.
func (h *Handler) BeginWebSocketShutdown() {
	r := &h.downstreamWS
	r.mu.Lock()
	if r.draining {
		r.mu.Unlock()
		return
	}
	r.draining = true
	var idle []*downstreamWS
	if len(r.sockets) > 0 {
		r.done = make(chan struct{})
	}
	for s, active := range r.sockets {
		if !active {
			idle = append(idle, s)
		}
	}
	r.mu.Unlock()
	for _, s := range idle {
		s.cancel()
		// Interrupt a blocking read without contending with a WebSocket writer.
		_ = s.conn.UnderlyingConn().SetReadDeadline(time.Now())
	}
}

// WaitWebSocketShutdown force-closes stragglers when the server's shared
// drain budget expires. It can also be called again to join their cleanup.
func (h *Handler) WaitWebSocketShutdown(ctx context.Context) error {
	h.BeginWebSocketShutdown()
	r := &h.downstreamWS
	r.mu.Lock()
	done := r.done
	r.mu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		r.mu.Lock()
		active := make([]*downstreamWS, 0, len(r.sockets))
		for s := range r.sockets {
			active = append(active, s)
		}
		r.mu.Unlock()
		for _, s := range active {
			s.cancel()
			_ = s.conn.Close()
		}
		return ctx.Err()
	}
}
