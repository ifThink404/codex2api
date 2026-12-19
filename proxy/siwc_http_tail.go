package proxy

import (
	"context"
	"io"
	"time"
)

// A completed SSE response can still have its final HTTP chunk pending. Cancel
// before consuming it and net/http cannot reuse the connection. Drain only a
// bounded transport tail, before publishing the terminal event to a caller
// that may immediately close its body. Never wait indefinitely for HTTP EOF.
func finishSIWCHTTPTail(ctx context.Context, cancel context.CancelFunc, source io.ReadCloser) {
	if ctx.Err() != nil {
		return
	}
	// The terminal event already determines the outcome. A timeout discarding
	// the transport tail is not a new inference/stream failure in diagnostics.
	if traced, ok := source.(*tracedResponseBody); ok {
		source = traced.ReadCloser
	}
	done := make(chan struct{})
	timer := time.AfterFunc(100*time.Millisecond, func() {
		cancel()
		_ = source.Close()
		close(done)
	})
	_, _ = io.CopyN(io.Discard, source, 64<<10)
	if !timer.Stop() {
		<-done
	}
}
