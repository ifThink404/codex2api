package proxy

import (
	"context"
	"errors"
	"time"

	ws "github.com/coder/websocket"
	"github.com/tidwall/gjson"
)

// Local connection IDs and allowlisted event names only. In particular, close
// reasons, response IDs and event contents never enter this diagnostic.
type siwcWebsocketDiagnostic struct {
	ExecutorID                        string                           `json:"executor_id,omitempty"`
	PoolKeyHash                       string                           `json:"pool_key_hash,omitempty"`
	RouteHash                         string                           `json:"route_hash,omitempty"`
	CompletedBeforeRequest            uint64                           `json:"completed_before_request"`
	SinceLastCompletedMS              *int64                           `json:"since_last_completed_ms,omitempty"`
	ReplacedConnection                *siwcRetiredConnectionDiagnostic `json:"replaced_connection,omitempty"`
	Activity                          *siwcSocketActivityDiagnostic    `json:"activity,omitempty"`
	Failure                           *siwcSocketFailureDiagnostic     `json:"failure,omitempty"`
	FailedAtUnixMS                    int64                            `json:"failed_at_unix_ms,omitempty"`
	RequestElapsedMS                  int64                            `json:"request_elapsed_ms"`
	LastEventAgoMS                    *int64                           `json:"last_event_ago_ms,omitempty"`
	EventBytes                        uint64                           `json:"event_bytes"`
	activity                          *siwcSocketActivity
	started, lastEventAt, connectedAt time.Time
	IdleTimeoutSeconds                int    `json:"idle_timeout_seconds"`
	MaxLifetimeSeconds                int    `json:"max_lifetime_seconds"`
	ConnectionAgeMS                   int64  `json:"connection_age_ms"`
	ReplacedConnectionAgeMS           int64  `json:"replaced_connection_age_ms,omitempty"`
	ReplacedConnectionCloseCode       int    `json:"replaced_connection_close_code,omitempty"`
	ConnectionOrigin                  string `json:"connection_origin,omitempty"`
	ConnectionID                      string `json:"connection_id,omitempty"`
	HandshakeStatus                   int    `json:"handshake_status,omitempty"`
	HandshakeDecision                 string `json:"handshake_decision,omitempty"`
	UpgradeAttempts                   int    `json:"upgrade_attempts,omitempty"`
	HandshakeRetries                  int    `json:"handshake_retries,omitempty"`
	HandshakeRetryStatus              int    `json:"handshake_retry_status,omitempty"`
	EventsReceived                    int    `json:"events_received"`
	LastEvent                         string `json:"last_event,omitempty"`
	TerminalEvent                     string `json:"terminal_event,omitempty"`
	PayloadWritten                    bool   `json:"payload_written"`
	RecoveryAttempts                  int    `json:"recovery_attempts,omitempty"`
	ReadInitialRetries                int    `json:"read_initial_retries,omitempty"`
	ReadInitialRetryCloseCode         int    `json:"read_initial_retry_close_code,omitempty"`
	ReadInitialRetryPreambleEvents    int    `json:"read_initial_retry_preamble_events,omitempty"`
	FailureStage                      string `json:"failure_stage,omitempty"`
	CloseCode                         int    `json:"close_code,omitempty"`
	ContextCanceled                   bool   `json:"context_canceled,omitempty"`
}

func (d *siwcWebsocketDiagnostic) event(data []byte) {
	d.EventsReceived++
	d.EventBytes += uint64(len(data))
	d.lastEventAt = time.Now()
	kind := gjson.GetBytes(data, "type").String()
	switch kind {
	case "response.metadata", "codex.response.metadata", "codex.rate_limits", "response.created", "response.in_progress", "response.queued",
		"response.output_item.added", "response.output_item.done", "response.content_part.added", "response.content_part.done",
		"response.output_text.delta", "response.output_text.done", "response.reasoning_summary_text.delta", "response.reasoning_summary_text.done",
		"response.reasoning_summary_part.added", "response.reasoning_summary_part.done", "response.function_call_arguments.delta",
		"response.function_call_arguments.done", "response.custom_tool_call_input.delta", "response.custom_tool_call_input.done",
		"response.web_search_call.in_progress", "response.web_search_call.searching", "response.web_search_call.completed",
		"response.completed", "response.incomplete", "response.failed", "error":
		d.LastEvent = kind
	default:
		d.LastEvent = "other"
	}
	if siwcTerminal(kind) {
		d.TerminalEvent = d.LastEvent
	}
}

func (d *siwcWebsocketDiagnostic) failed(ctx context.Context, stage string, err error) {
	d.FailureStage = stage
	if code := ws.CloseStatus(err); code >= 1000 {
		d.CloseCode = int(code)
	}
	d.ContextCanceled = ctx.Err() != nil
	d.Failure = siwcSocketFailure(ctx, err)
	d.FailedAtUnixMS = time.Now().UnixMilli()
	d.publish(ctx)
	UpstreamTransportObserver(ctx).update(func(upstream *UpstreamTransportDiagnostic) {
		if upstream.ErrorSource != "" {
			return
		}
		upstream.ErrorSource, upstream.ErrorStage = "upstream_ws", stage
		if errors.Is(err, errSIWCTransportQueueTimeout) {
			upstream.ErrorSource, upstream.ErrorStage = "gateway", "connection_queue"
		}
		if ctx.Err() != nil {
			upstream.ErrorSource, upstream.ErrorStage = "request_context", "canceled"
		}
		if d.CloseCode != 0 {
			upstream.CloseCode = d.CloseCode
		}
	})
}

func (d siwcWebsocketDiagnostic) publish(ctx context.Context) {
	now := time.Now()
	d.Activity = d.activity.snapshot(now)
	if !d.started.IsZero() {
		d.RequestElapsedMS = max(0, now.Sub(d.started).Milliseconds())
	}
	if !d.connectedAt.IsZero() {
		d.ConnectionAgeMS = max(0, now.Sub(d.connectedAt).Milliseconds())
	}
	if !d.lastEventAt.IsZero() {
		age := max(0, now.Sub(d.lastEventAt).Milliseconds())
		d.LastEventAgoMS = &age
	}
	a, _ := ctx.Value(siwcTimingKey{}).(*siwcTimingAudit)
	if a == nil {
		return
	}
	a.mu.Lock()
	a.websocket = &d
	a.mu.Unlock()
	siwcDiagnosticObserver(ctx).update(func(upstream *UpstreamTransportDiagnostic) {
		if upstream.SIWC == nil {
			return
		}
		copy := *upstream.SIWC
		copy.Websocket = &d
		upstream.SIWC = &copy
	})
}

func siwcWebsocketSnapshot(ctx context.Context) *siwcWebsocketDiagnostic {
	a, _ := ctx.Value(siwcTimingKey{}).(*siwcTimingAudit)
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.websocket == nil {
		return nil
	}
	copy := *a.websocket
	return &copy
}
