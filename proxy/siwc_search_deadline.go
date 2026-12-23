package proxy

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/tidwall/gjson"
)

type siwcSearchLimits struct {
	first, idle, total time.Duration
}

func (v siwcSearchLimits) defaults() siwcSearchLimits {
	if v.first <= 0 {
		v.first = 2 * time.Minute
	}
	if v.idle <= 0 {
		v.idle = 2 * time.Minute
	}
	if v.total <= 0 {
		v.total = 5 * time.Minute
	}
	return v
}

var (
	errSearchNoProgress = errors.New("search first content timeout")
	errSearchIdle       = errors.New("search progress timeout")
	errSearchTotal      = errors.New("search total timeout")
	errSearchTransport  = errors.New("search transport deadline")
)

type siwcSearchProgress struct {
	FirstMS    *int64 `json:"first_progress_ms,omitempty"`
	LastMS     *int64 `json:"last_progress_ms,omitempty"`
	TerminalMS *int64 `json:"terminal_ms,omitempty"`
	Deadline   string `json:"deadline,omitempty"`
}

// A single timer checks the most recent semantic progress when it wakes.
// Content deltas only update an instant. They never create timers/goroutines.
// Parent cancellation, the underlying network deadlines and the byte limit
// remain independent and can all finish the search sooner.
type siwcSearchDeadline struct {
	mu                             sync.Mutex
	started, first, last, terminal time.Time
	limits                         siwcSearchLimits
	timer                          *time.Timer
	cancel                         context.CancelCauseFunc
	stopped                        bool
}

func newSIWCSearchDeadline(parent context.Context, limits siwcSearchLimits) (context.Context, *siwcSearchDeadline) {
	limits = limits.defaults()
	ctx, cancel := context.WithCancelCause(parent)
	d := &siwcSearchDeadline{started: time.Now(), limits: limits, cancel: cancel}
	d.mu.Lock()
	d.timer = time.AfterFunc(min(limits.first, limits.total), d.expire)
	d.mu.Unlock()
	return ctx, d
}

func (d *siwcSearchDeadline) nextLocked() (time.Time, error) {
	when, reason := d.started.Add(d.limits.first), errSearchNoProgress
	if !d.last.IsZero() {
		when, reason = d.last.Add(d.limits.idle), errSearchIdle
	}
	if wall := d.started.Add(d.limits.total); !when.Before(wall) {
		return wall, errSearchTotal
	}
	return when, reason
}

func (d *siwcSearchDeadline) expire() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	next, reason := d.nextLocked()
	if delay := time.Until(next); delay > 0 {
		d.timer.Reset(delay)
		return
	}
	d.stopped = true
	d.cancel(reason)
}

func searchDeadlineReason(ctx context.Context) string {
	switch context.Cause(ctx) {
	case errSearchTotal:
		return "total"
	case errSearchTransport:
		return "transport"
	case errSearchNoProgress:
		return "first_content"
	case errSearchIdle:
		return "idle"
	}
	return ""
}

func searchProgressEvent(kind string, data []byte) bool {
	switch kind {
	case "response.output_text.delta", "response.reasoning_text.delta", "response.reasoning_summary_text.delta":
		return gjson.Get(borrowedJSONString(data), "delta").Str != ""
	case "response.web_search_call.searching", "response.web_search_call.completed":
		return true
	case "response.output_item.done", "response.output_item.added":
		switch gjson.GetBytes(data, "item.type").Str {
		case "web_search_call":
			return gjson.GetBytes(data, "item.id").Str != "" || gjson.GetBytes(data, "item.status").Str == "completed"
		case "message":
			return kind == "response.output_item.done" && gjson.GetBytes(data, "item.content.0.text").Str != ""
		}
	}
	return false
}

func (d *siwcSearchDeadline) observe(kind string, event []byte) {
	terminal := siwcTerminal(kind)
	if !terminal && !searchProgressEvent(kind, event) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	now := time.Now()
	// A late frame racing a delayed timer cannot extend the hard limit.
	if next, reason := d.nextLocked(); !now.Before(next) {
		d.stopped = true
		d.timer.Stop()
		d.cancel(reason)
		return
	}
	if terminal {
		d.terminal = now
		d.stopped = true
		d.timer.Stop()
		return
	}
	if d.first.IsZero() {
		d.first = now
	}
	d.last = now
}

func (d *siwcSearchDeadline) finish(ctx context.Context) {
	d.mu.Lock()
	d.stopped = true
	d.timer.Stop()
	elapsed := func(at time.Time) *int64 {
		if at.IsZero() {
			return nil
		}
		ms := at.Sub(d.started).Milliseconds()
		return &ms
	}
	progress := &siwcSearchProgress{FirstMS: elapsed(d.first), LastMS: elapsed(d.last), TerminalMS: elapsed(d.terminal), Deadline: searchDeadlineReason(ctx)}
	d.mu.Unlock()
	UpstreamTransportObserver(ctx).update(func(transport *UpstreamTransportDiagnostic) {
		if transport.SIWC != nil {
			diag := *transport.SIWC
			diag.SearchProgress = progress
			transport.SIWC = &diag
		}
	})
}
