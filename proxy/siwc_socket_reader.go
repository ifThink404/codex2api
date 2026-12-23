package proxy

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/internal/swgateway"
	"github.com/tidwall/gjson"
)

// One reader lives as long as the socket, including between requests. Reading
// handles upstream Ping/Pong/Close frames; it never sends an inference request.
// The unbuffered handoff retains at most one read-ahead data frame (bounded by
// the socket read limit), rather than accumulating a second response buffer.
type siwcSocketReader struct {
	conn            *ws.Conn
	cancel          context.CancelFunc
	lifetime        context.Context
	activity        *siwcSocketActivity
	pendingBytes    *atomic.Int64
	heartbeat       *time.Timer
	heartbeatConfig func() (bool, time.Duration)
	heartbeatBase   time.Time
	heartbeatTick   time.Duration
	idleTimeout     time.Duration
	dataTimeout     time.Duration
	events          chan []byte
	done            chan struct{}
	mu              sync.Mutex
	active          bool
	altTerminal     bool
	gatewayKey      swgateway.Key // Immutable registration authenticated at socket handshake.
	gatewayEligible bool          // cleared permanently if a turn cannot prove the same owner.
	err             error
	reason          string
}

func newSIWCSocketReader(lifetime context.Context, conn *ws.Conn, connected *atomic.Bool, activity *siwcSocketActivity, keepalive func() (bool, time.Duration), onClosed func(*siwcSocketReader), gatewayKey swgateway.Key, pending ...*atomic.Int64) *siwcSocketReader {
	ctx, cancel := context.WithCancel(lifetime)
	r := &siwcSocketReader{gatewayKey: gatewayKey, gatewayEligible: gatewayKey.RegistrationID != "", conn: conn, cancel: cancel, lifetime: ctx, activity: activity, heartbeatConfig: keepalive, heartbeatBase: time.Now(), heartbeatTick: siwcWSKeepaliveTick, events: make(chan []byte), done: make(chan struct{})}
	if len(pending) > 0 {
		r.pendingBytes = pending[0]
	} else {
		r.pendingBytes = new(atomic.Int64)
	}
	r.mu.Lock()
	siwcHeartbeatReaders.Store(r, struct{}{})
	r.scheduleHeartbeatLocked()
	r.mu.Unlock()
	go func() {
		defer func() {
			// Publish completion before the callback takes the pool lock. Active
			// owners may join this reader independently of pool retirement.
			close(r.done)
			if onClosed != nil {
				onClosed(r)
			}
		}()
		defer cancel()
		defer siwcHeartbeatReaders.Delete(r)
		defer r.pendingBytes.Store(0)
		defer r.stopHeartbeat()
		defer connected.Store(false)
		defer conn.CloseNow()
		for {
			_, data, err := conn.Read(ctx)
			r.mu.Lock()
			if err != nil {
				if r.err == nil {
					r.err, r.reason = err, "upstream_idle_close"
					if r.active {
						r.reason = "upstream_read_error"
					}
				}
				r.mu.Unlock()
				return
			}
			activity.dataFrames.Add(1)
			activity.dataBytes.Add(uint64(len(data)))
			received := time.Now()
			activity.lastData.Store(received.UnixMilli())
			kind := gjson.GetBytes(data, "type").String()
			// Timing trailers describe the preceding exchange and must not be
			// delivered as the first event of the next model response.
			if kind == "responsesapi.websocket_timing" {
				r.mu.Unlock()
				continue
			}
			if !r.active {
				switch kind {
				case "codex.response.metadata", "codex.rate_limits", "response.metadata":
					r.mu.Unlock()
					continue
				default:
					// Unsolicited model/error frames cannot belong to a later
					// request. Retire the socket without replaying anything.
					r.err = errors.New("unexpected SIWC event while WebSocket is idle")
					r.reason = "upstream_idle_event"
					r.mu.Unlock()
					return
				}
			}
			observeMetadata := kind == "codex.response.metadata" && r.gatewayEligible
			alternate := r.altTerminal && swAlternateTerminal(kind)
			if siwcTerminal(kind) || alternate {
				r.active = false
				r.heartbeatBase = time.Now()
				r.scheduleHeartbeatLocked()
			}
			r.mu.Unlock()
			if alternate {
				data = swAlternateTerminalData(kind, data)
			}
			if observeMetadata {
				observeSWGatewayMetadata(r.gatewayKey, data, received)
			}
			r.pendingBytes.Store(int64(cap(data)))
			select {
			case r.events <- data:
			case <-ctx.Done():
				r.mu.Lock()
				if r.err == nil {
					r.err, r.reason = ctx.Err(), "connection_canceled"
				}
				r.mu.Unlock()
				return
			}
			r.pendingBytes.Store(0)
		}
	}()
	return r
}

// Called under the connection request lease, before sending the payload.
func (r *siwcSocketReader) begin(key ...swgateway.Key) error {
	return r.beginTurn(false, key...)
}

func (r *siwcSocketReader) beginTurn(altTerminal bool, key ...swgateway.Key) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	if r.active {
		return errors.New("SIWC WebSocket response is still active")
	}
	r.active = true
	r.altTerminal = altTerminal
	if len(key) != 1 || key[0] != r.gatewayKey {
		// No per-turn correlation on the metadata frame. After encountering
		// an unproven borrower, ignore late frames even if a later turn
		// matches the original owner again. The model stream remains usable.
		r.gatewayEligible = false
	}
	if r.heartbeat != nil {
		r.heartbeat.Stop()
		r.heartbeat = nil
	}
	return nil
}

func (r *siwcSocketReader) failure() (error, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err, r.reason
}

func (r *siwcSocketReader) read(ctx context.Context) ([]byte, error) {
	timeout := r.idleTimeout
	if timeout <= 0 {
		timeout = siwcUpstreamIdleTimeout
	}
	started := time.Now()
	dataTimeout := r.dataTimeout
	if dataTimeout <= 0 {
		dataTimeout = siwcUpstreamDataTimeout
	}
	// Persistent inference and explicit compaction can both be silent.
	// Keep a separate clock for pings so they cannot renew the data deadline.
	compact, _ := ctx.Value(siwcCompactionRequestKey{}).(bool)
	persistent, _ := ctx.Value(siwcPersistentReadKey{}).(bool)
	maintain := compact || persistent
	lastPing := started
	wait := min(timeout, dataTimeout)
	if maintain {
		var err error
		if wait, err = r.activeHeartbeat(ctx, &lastPing, wait); err != nil {
			return nil, err
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case data := <-r.events:
			return data, nil
		case <-r.done:
			err, _ := r.failure()
			return nil, err
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			remaining, err := r.remainingReadTime(started, time.Now(), timeout, dataTimeout)
			if err != nil {
				return nil, err
			}
			if maintain {
				remaining, err = r.activeHeartbeat(ctx, &lastPing, remaining)
				if err != nil {
					return nil, err
				}
			}
			timer.Reset(remaining)
		}
	}
}

func (r *siwcSocketReader) remainingReadTime(started, now time.Time, idleTimeout, dataTimeout time.Duration) (time.Duration, error) {
	progressRemaining := dataTimeout - now.Sub(started)
	if progressRemaining <= 0 {
		return 0, siwcUpstreamDataTimeoutError{}
	}
	// Receiving a control frame proves the route is alive during silent
	// reasoning. Sending a Ping or receiving one cannot extend the data limit.
	last := started
	if r.activity != nil {
		received := max(r.activity.lastData.Load(), r.activity.lastPing.Load(), r.activity.lastPong.Load())
		if stamp := time.UnixMilli(received); stamp.After(last) {
			last = stamp
		}
	}
	idleRemaining := idleTimeout - now.Sub(last)
	if idleRemaining <= 0 {
		return 0, siwcUpstreamIdleError{}
	}
	return min(idleRemaining, progressRemaining), nil
}

func (r *siwcSocketReader) close() {
	r.cancel()
	_ = r.conn.CloseNow()
	<-r.done // No events or connected-state updates can leak into a replacement.
}
