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

// Arm only while waiting for the upstream body, never while the consumer is
// writing to a slow downstream. Cancellation unblocks net/http's body read.
type siwcIdleBody struct {
	io.ReadCloser
	timeout time.Duration
	cancel  context.CancelFunc
}

func (b *siwcIdleBody) Read(p []byte) (int, error) {
	var mu sync.Mutex
	finished, expired := false, false
	timer := time.AfterFunc(b.timeout, func() {
		mu.Lock()
		defer mu.Unlock()
		if !finished {
			expired = true
			b.cancel()
		}
	})
	n, err := b.ReadCloser.Read(p)
	mu.Lock()
	finished = true
	timer.Stop()
	if expired {
		err = siwcUpstreamIdleError{}
	}
	mu.Unlock()
	return n, err
}
