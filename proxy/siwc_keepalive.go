package proxy

import (
	"bytes"
	"context"
	"sync"
	"time"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

// Reuse the existing settings; the pool's business-idle deadline stays separate.
const siwcWSKeepaliveTick = 5 * time.Second
const siwcWSKeepaliveWriteTimeout = 5 * time.Second

var siwcHeartbeatReaders sync.Map // live *siwcSocketReader, no frame or request context

func init() {
	go func() {
		for range auth.WSKeepaliveChanges() {
			siwcHeartbeatReaders.Range(func(key, _ any) bool {
				r := key.(*siwcSocketReader)
				r.mu.Lock()
				r.scheduleHeartbeatLocked()
				r.mu.Unlock()
				return true
			})
		}
	}()
}

func (e *siwcExecutor) keepaliveSettings() (bool, time.Duration) {
	return e.store.CodexWSKeepaliveEnabled() && !currentRuntimeSettings().CodexWSWeakNetworkMode,
		time.Duration(e.store.CodexWSKeepaliveIntervalSec()) * time.Second
}

// Caller holds r.mu. One timer belongs to this exact physical socket; no
// request context, prompt or credentials are retained by the callback.
func (r *siwcSocketReader) scheduleHeartbeatLocked() {
	if r.heartbeat != nil {
		r.heartbeat.Stop()
		r.heartbeat = nil
	}
	if r.active || r.err != nil || r.lifetime.Err() != nil {
		return
	}
	enabled, interval := r.heartbeatConfig()
	r.activity.keepaliveEnabled.Store(enabled)
	r.activity.keepaliveIntervalSeconds.Store(int64(interval / time.Second))
	if enabled {
		wait := max(time.Millisecond, time.Until(r.heartbeatBase.Add(interval)))
		r.heartbeat = time.AfterFunc(wait, r.sendIdleHeartbeat)
	}
}

func (r *siwcSocketReader) stopHeartbeat() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.heartbeat != nil {
		r.heartbeat.Stop()
		r.heartbeat = nil
	}
}

func (r *siwcSocketReader) sendIdleHeartbeat() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active || r.err != nil || r.lifetime.Err() != nil {
		return
	}
	enabled, interval := r.heartbeatConfig()
	if !enabled || time.Since(r.heartbeatBase) < interval {
		r.scheduleHeartbeatLocked()
		return
	}
	// Serialize the short control write against begin(), not the pool or a
	// model upload. Do not wait for Pong or invent an inference as a probe.
	if err := r.writeHeartbeatLocked(r.lifetime, siwcWSKeepaliveWriteTimeout); err != nil {
		if r.lifetime.Err() == nil {
			r.err, r.reason = err, "idle_heartbeat_write_error"
			r.cancel()
		}
		return
	}
	r.heartbeatBase = time.Now()
	// Never touch idleSince, completedRequests, account affinity or pool reuse.
	// Closing/evicting this socket cancels its lifetime and stops this timer.
	r.scheduleHeartbeatLocked()
}

// The flag is per prepared frame, never per connection. A retry with full
// history can resolve configuration updates differently from a delta.
type siwcPersistentReadKey struct{}

// Only the existing final wire decision can extend a wait. Do not add
// inference controls, interpret metadata, or turn a prewarm into a request.
func (a siwcRequestAdaptation) waitsForReasoning(body []byte) bool {
	return a.SentReasoningEffort == "disabled" && gjson.Get(borrowedJSONString(body), "generate").Type != gjson.False
}

func siwcReadContext(ctx context.Context, persistent bool) context.Context {
	if !persistent {
		return ctx
	}
	return context.WithValue(ctx, siwcPersistentReadKey{}, true)
}

// The read loop already owns a timer for transport and data silence. Use it
// during persistent inference and explicit server_auto waits.
// Neither a sent ping nor a received pong is model progress.
func (r *siwcSocketReader) activeHeartbeat(ctx context.Context, last *time.Time, remaining time.Duration) (time.Duration, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.active || r.err != nil || r.heartbeatConfig == nil || r.lifetime.Err() != nil || ctx.Err() != nil {
		return remaining, nil
	}
	enabled, interval := r.heartbeatConfig()
	r.activity.keepaliveEnabled.Store(enabled)
	r.activity.keepaliveIntervalSeconds.Store(int64(interval / time.Second))
	next := remaining
	if r.heartbeatTick > 0 {
		next = min(next, r.heartbeatTick)
	}
	if !enabled || interval <= 0 {
		return next, nil
	}
	if wait := time.Until(last.Add(interval)); wait > 0 {
		return min(next, wait), nil
	}
	if err := r.writeHeartbeatLocked(ctx, min(siwcWSKeepaliveWriteTimeout, remaining)); err != nil {
		return 0, err
	}
	*last = time.Now()
	return min(next, interval), nil
}

func (r *siwcSocketReader) writeHeartbeatLocked(parent context.Context, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if err := r.conn.WritePing(ctx, []byte("siwc-keepalive")); err != nil {
		if parent.Err() == nil {
			r.activity.pingFailures.Add(1)
		}
		return err
	}
	r.activity.pingsSent.Add(1)
	r.activity.lastPingSent.Store(time.Now().UnixMilli())
	return nil
}

// SW can finish uploading a persistent turn or compaction before the first
// WS event or HTTP headers arrive. Reuse the single-writer header wait loop
// for just this attempt, without enabling continuous retries or committing
// HTTP 200 during queueing, authentication, or a failed handshake.
func withSWHeaderKeepalive(ctx context.Context, body []byte, compact bool) context.Context {
	parent, ok := continuousRetryKeepaliveForContext(ctx).(*requestContinuousRetryKeepalive)
	if !ok || parent == nil || parent.Active() || parent.write == nil {
		return ctx
	}
	// This check only decides whether to poll during the header wait.
	// No heartbeat is sent without a matching, completed upload below.
	if !compact && !bytes.Contains(body, []byte("disabled")) &&
		!bytes.Contains(body, []byte("persistent")) && !bytes.Contains(body, []byte("configuration_update")) &&
		!bytes.Contains(body, []byte("previous_response_id")) {
		return ctx
	}
	ctx = withSIWCTiming(ctx)
	audit := ctx.Value(siwcTimingKey{}).(*siwcTimingAudit)
	started := time.Now()
	wait := &requestContinuousRetryKeepalive{
		active: true, last: started, cancel: parent.cancel,
		write: func() error {
			audit.mu.Lock()
			sent := !audit.sent.Before(started) && (compact || audit.persistent)
			audit.mu.Unlock()
			if !sent {
				return nil
			}
			return parent.write()
		},
	}
	return context.WithValue(ctx, continuousRetryKeepaliveContextKey{}, wait)
}
