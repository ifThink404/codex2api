package proxy

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Relays can discard SSE comments. Waiting 30s to release response.created
// risks a client timeout before the first parsed event. Use the ordinary
// SSE heartbeat interval here. The WS writer still owns its own clock.
var swCompactionProgressInterval = defaultDownstreamSSEKeepaliveInterval

type swCompactionProgress struct {
	next       time.Time
	interval   time.Duration
	responseID string
	sequence   int64
	inserted   bool
	stopped    bool
}

func newSWCompactionProgress(projected, buffered bool) *swCompactionProgress {
	if !projected || buffered || swCompactionProgressInterval <= 0 {
		return nil
	}
	return &swCompactionProgress{
		next: time.Now().Add(swCompactionProgressInterval), interval: swCompactionProgressInterval,
	}
}

// Observe only public frames, after response identity mapping. Do not retain
// the upstream response, and never number injected events in the upstream
// projector: its goroutine may already have prepared the terminal frames.
func (p *swCompactionProgress) observe(data []byte) ([]byte, error) {
	if p == nil || (p.stopped && !p.inserted) {
		return data, nil
	}
	if !p.stopped {
		kind := gjson.GetBytes(data, "type").Str
		switch {
		case isPreContentLifecycleEvent(kind):
			id := gjson.GetBytes(data, "response.id")
			status := gjson.GetBytes(data, "response.status").Str
			if (status != "" && status != "in_progress" && status != "queued") ||
				(p.responseID != "" && id.Exists() && id.Str != p.responseID) {
				p.stopped = true
			} else if p.responseID == "" && id.Type == gjson.String && id.Str != "" && safeDiagnosticToken(id.Str) == id.Str {
				p.responseID = strings.Clone(id.Str)
			}
		case kind == "response.queued", isCodexPreflightSSEEvent(kind):
		default:
			// In particular, stop before the selected checkpoint's added/done
			// pair. Never interleave a heartbeat with final delivery or errors.
			p.stopped = true
		}
	}
	if !p.inserted {
		if !p.stopped {
			p.sequence = gjson.GetBytes(data, "sequence_number").Int() + 1
		}
		return data, nil
	}
	out, err := sjson.SetBytes(data, "sequence_number", p.sequence)
	p.sequence++
	return out, err
}

// Called under the same serialization as real downstream events. A progress
// frame never enters the model-output, accounting or upstream activity paths.
func (p *swCompactionProgress) due(now time.Time) []byte {
	if p == nil || p.stopped || p.responseID == "" || now.Before(p.next) {
		return nil
	}
	p.next = p.next.Add(p.interval)
	if !p.next.After(now) {
		p.next = now.Add(p.interval)
	}
	frame, _ := json.Marshal(map[string]any{
		"type": "response.in_progress", "sequence_number": p.sequence,
		"response": map[string]any{
			"id": p.responseID, "object": "response", "status": "in_progress", "output": []any{},
		},
	})
	p.inserted = true
	p.sequence++
	return frame
}

// WebSocket pings and already-active SSE retry heartbeats run on the sole
// reader/dispatcher goroutine. Scope the additional write to this stream,
// leaving the request's keepalive and all subsequent attempts untouched.
func (p *swCompactionProgress) withKeepalive(ctx context.Context, tick func() error) context.Context {
	if p == nil {
		return ctx
	}
	parent, _ := continuousRetryKeepaliveForContext(ctx).(*requestContinuousRetryKeepalive)
	if !parent.Active() || parent.write == nil {
		return ctx
	}
	local := *parent
	local.write = func() error {
		if err := parent.write(); err != nil {
			return err
		}
		return tick()
	}
	return context.WithValue(ctx, continuousRetryKeepaliveContextKey{}, &local)
}
