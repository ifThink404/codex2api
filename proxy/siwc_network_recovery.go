package proxy

import (
	"context"
	"io"
	"sync"
	"time"
)

// This is wire inactivity, not generation duration or the pool's idle-retention
// setting. A broken route must not retain an execution lease indefinitely.
const siwcUpstreamIdleTimeout = 5 * time.Minute

// Heartbeats tolerate long reasoning, but cannot keep an execution slot forever.
const siwcUpstreamDataTimeout = 15 * time.Minute

type siwcUpstreamDataTimeoutError struct{}

func (siwcUpstreamDataTimeoutError) Error() string {
	return "SIWC upstream stalled: no data frames before progress timeout (heartbeats do not extend it)"
}
func (siwcUpstreamDataTimeoutError) Timeout() bool   { return true }
func (siwcUpstreamDataTimeoutError) Temporary() bool { return true }

func (e *siwcExecutor) upstreamDataTimeout() time.Duration {
	if e.streamDataTimeout > 0 {
		return e.streamDataTimeout
	}
	return siwcUpstreamDataTimeout
}

type siwcUpstreamIdleError struct{}

func (siwcUpstreamIdleError) Error() string {
	return "SIWC upstream connection inactive: no data received before idle timeout"
}
func (siwcUpstreamIdleError) Timeout() bool   { return true }
func (siwcUpstreamIdleError) Temporary() bool { return true }

func (e *siwcExecutor) upstreamIdleTimeout() time.Duration {
	if e.streamIdleTimeout > 0 {
		return e.streamIdleTimeout
	}
	return siwcUpstreamIdleTimeout
}

// The same HTTP transport pool serves ordinary turns. Scope the header
// timer to one explicitly compacting or persistent upload rather than
// changing the pool timeout. WroteRequest can race an early response.
type siwcHeaderWait struct {
	mu            sync.Mutex
	timer         *time.Timer
	done, expired bool
}

func (w *siwcHeaderWait) arm(limit time.Duration, cancel context.CancelFunc) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.done || w.timer != nil {
		return
	}
	w.timer = time.AfterFunc(limit, func() {
		w.mu.Lock()
		if w.done {
			w.mu.Unlock()
			return
		}
		w.expired = true
		w.mu.Unlock()
		cancel()
	})
}

func (w *siwcHeaderWait) finish() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.done = true
	if w.timer != nil {
		w.timer.Stop()
	}
	return w.expired
}

// Arm only while waiting for the upstream body, never while the consumer is
// writing to a slow downstream. Cancellation unblocks net/http's body read.
type siwcIdleBody struct {
	io.ReadCloser
	timeout     time.Duration
	dataTimeout time.Duration
	waited      time.Duration // single SSE reader only, excludes downstream delivery
	cancel      context.CancelFunc
}

// Only a nonempty SSE data event resets this budget. Transport comments can
// prove liveness, but cannot occupy a reasoning slot indefinitely.
func (b *siwcIdleBody) eventReceived() {
	b.waited = 0
}

func (b *siwcIdleBody) Read(p []byte) (int, error) {
	timeout := b.timeout
	progressLimit := b.dataTimeout > 0 && b.dataTimeout-b.waited <= timeout
	if progressLimit {
		timeout = b.dataTimeout - b.waited
		if timeout <= 0 {
			b.cancel()
			return 0, siwcUpstreamDataTimeoutError{}
		}
	}
	var mu sync.Mutex
	finished, expired := false, false
	var started time.Time
	if b.dataTimeout > 0 {
		started = time.Now()
	}
	timer := time.AfterFunc(timeout, func() {
		mu.Lock()
		defer mu.Unlock()
		if !finished {
			expired = true
			b.cancel()
		}
	})
	n, err := b.ReadCloser.Read(p)
	if b.dataTimeout > 0 {
		b.waited += time.Since(started)
	}
	mu.Lock()
	finished = true
	timer.Stop()
	if expired {
		if progressLimit {
			err = siwcUpstreamDataTimeoutError{}
		} else {
			err = siwcUpstreamIdleError{}
		}
	}
	mu.Unlock()
	return n, err
}
