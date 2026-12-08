package proxy

import (
	"context"
	"sync"
	"time"

	"github.com/codex2api/auth"
)

// Reuse the existing settings; the pool's business-idle deadline stays separate.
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
	ctx, cancel := context.WithTimeout(r.lifetime, siwcWSKeepaliveWriteTimeout)
	err := r.conn.WritePing(ctx, []byte("siwc-keepalive"))
	cancel()
	if err != nil {
		if r.lifetime.Err() == nil {
			r.activity.pingFailures.Add(1)
			r.err, r.reason = err, "idle_heartbeat_write_error"
			r.cancel()
		}
		return
	}
	r.activity.pingsSent.Add(1)
	r.activity.lastPingSent.Store(time.Now().UnixMilli())
	r.heartbeatBase = time.Now()
	// Never touch idleSince, completedRequests, account affinity or pool reuse.
	// Closing/evicting this socket cancels its lifetime and stops this timer.
	r.scheduleHeartbeatLocked()
}
