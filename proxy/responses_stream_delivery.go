package proxy

import (
	"time"

	"github.com/codex2api/security"
	"github.com/tidwall/gjson"
)

type ResponsesStreamDeliveryDiagnostic struct {
	ResponseIDResult   string `json:"response_id_result,omitempty"`
	ResponseIDHash     string `json:"response_id_hash,omitempty"`
	CreatedReceivedAt  int64  `json:"created_received_at_unix_ms,omitempty"`
	FinishedAt         int64  `json:"finished_at_unix_ms,omitempty"`
	TerminalEvent      string `json:"terminal_event,omitempty"`
	ResponseStatus     string `json:"response_status,omitempty"`
	IncompleteReason   string `json:"incomplete_reason,omitempty"`
	TerminalReceivedAt int64  `json:"terminal_received_at_unix_ms,omitempty"`
	CancelObservedAt   int64  `json:"cancel_observed_at_unix_ms,omitempty"`
	CancelReason       string `json:"cancel_reason,omitempty"`
	DrainTimeoutMS     int64  `json:"upstream_drain_timeout_ms,omitempty"`
	UsageSource        string `json:"usage_source"`
	UsageAfterCancel   bool   `json:"usage_received_after_cancel"`
	TerminalWrite      string `json:"terminal_write"`
	TerminalWriteAt    int64  `json:"terminal_write_at_unix_ms,omitempty"`
	TerminalFlushedAt  int64  `json:"terminal_flushed_at_unix_ms,omitempty"`
	DownstreamStatus   string `json:"downstream_status"`
	WriteError         string `json:"write_error,omitempty"`
	GatewayTerminal    string `json:"gateway_terminal_event,omitempty"`
	GatewayWrite       string `json:"gateway_terminal_write,omitempty"`
}

// Capture cancellation when it happens, rather than after the bounded upstream
// drain. This distinguishes a downstream timeout from a later upstream EOF.
func (observer *TransportObserver) ResponsesDownstreamCanceled(reason string, drainTimeout time.Duration) {
	observer.update(func(diagnostic *UpstreamTransportDiagnostic) {
		delivery := ResponsesStreamDeliveryDiagnostic{UsageSource: "missing", TerminalWrite: "not_seen"}
		if diagnostic.StreamDelivery != nil {
			delivery = *diagnostic.StreamDelivery
		}
		if delivery.CancelObservedAt == 0 {
			delivery.CancelObservedAt = time.Now().UnixMilli()
			delivery.CancelReason = reason
			delivery.DrainTimeoutMS = drainTimeout.Milliseconds()
		}
		diagnostic.StreamDelivery = &delivery
	})
}

// Keep a locally generated error distinct from an upstream terminal. A bare
// upstream EOF must not become a fabricated upstream response.completed.
func (observer *TransportObserver) ResponsesGatewayTerminalWrite(eventType string, err error) {
	observer.update(func(diagnostic *UpstreamTransportDiagnostic) {
		delivery := ResponsesStreamDeliveryDiagnostic{UsageSource: "missing", TerminalWrite: "not_seen"}
		if diagnostic.StreamDelivery != nil {
			delivery = *diagnostic.StreamDelivery
		}
		delivery.GatewayTerminal, delivery.GatewayWrite = eventType, "flushed"
		if err != nil {
			delivery.GatewayWrite = "failed"
			delivery.WriteError = security.SafeTruncate(security.MaskSensitiveData(err.Error()), 256)
		}
		diagnostic.StreamDelivery = &delivery
	})
}

func (observer *TransportObserver) ResponsesTerminal(eventType string, payload []byte, canceled bool) {
	if observer == nil {
		return
	}
	switch eventType {
	case "response.created":
		// A short identifier links an interrupted generation to later ID-only
		// continuations, without retaining the response body or adding a cache.
		id := gjson.GetBytes(payload, "response.id").String()
		observer.update(func(diagnostic *UpstreamTransportDiagnostic) {
			delivery := ResponsesStreamDeliveryDiagnostic{UsageSource: "missing", TerminalWrite: "not_seen"}
			if diagnostic.StreamDelivery != nil {
				delivery = *diagnostic.StreamDelivery
			}
			delivery.ResponseIDHash = siwcQueueIDHash(id)
			delivery.CreatedReceivedAt = time.Now().UnixMilli()
			diagnostic.StreamDelivery = &delivery
		})
		return
	case "response.completed", "response.done", "response.incomplete", "response.failed", "response.error", "response.canceled", "response.cancelled", "error":
	default:
		return
	}
	delivery := ResponsesStreamDeliveryDiagnostic{
		ResponseIDHash:     siwcQueueIDHash(gjson.GetBytes(payload, "response.id").String()),
		TerminalEvent:      eventType,
		ResponseStatus:     safeDiagnosticToken(gjson.GetBytes(payload, "response.status").String()),
		IncompleteReason:   safeDiagnosticToken(gjson.GetBytes(payload, "response.incomplete_details.reason").String()),
		TerminalReceivedAt: time.Now().UnixMilli(),
		UsageSource:        "missing", TerminalWrite: "not_attempted", DownstreamStatus: "pending",
	}
	switch delivery.ResponseStatus {
	case "", "completed", "incomplete", "failed", "canceled", "cancelled":
	default:
		delivery.ResponseStatus = "unknown"
	}
	switch delivery.IncompleteReason {
	case "", "max_output_tokens", "content_filter":
	default:
		delivery.IncompleteReason = "other"
	}
	if gjson.GetBytes(payload, "response.usage").IsObject() {
		delivery.UsageSource = "upstream"
		delivery.UsageAfterCancel = canceled
	}
	if canceled {
		delivery.CancelObservedAt = time.Now().UnixMilli()
	}
	observer.update(func(diagnostic *UpstreamTransportDiagnostic) {
		if previous := diagnostic.StreamDelivery; previous != nil {
			delivery.CreatedReceivedAt = previous.CreatedReceivedAt
			delivery.ResponseIDResult = previous.ResponseIDResult
			if delivery.ResponseIDHash == "" {
				delivery.ResponseIDHash = previous.ResponseIDHash
			}
		}
		if previous := diagnostic.StreamDelivery; previous != nil && previous.CancelObservedAt > 0 {
			delivery.CancelObservedAt = previous.CancelObservedAt
			delivery.CancelReason = previous.CancelReason
			delivery.DrainTimeoutMS = previous.DrainTimeoutMS
		}
		diagnostic.StreamDelivery = &delivery
	})
}

func (observer *TransportObserver) ResponsesTerminalWrite(disposition string, err error) {
	observer.update(func(diagnostic *UpstreamTransportDiagnostic) {
		if diagnostic.StreamDelivery == nil {
			return
		}
		delivery := *diagnostic.StreamDelivery
		delivery.TerminalWrite = disposition
		delivery.TerminalWriteAt = time.Now().UnixMilli()
		if err != nil {
			delivery.TerminalWrite = "failed"
			delivery.WriteError = security.SafeTruncate(security.MaskSensitiveData(err.Error()), 256)
		} else if disposition == "flushed" {
			delivery.TerminalFlushedAt = delivery.TerminalWriteAt
		}
		diagnostic.StreamDelivery = &delivery
	})
}

func (observer *TransportObserver) ResponsesDeliveryFinished(ctxErr, writeErr error) {
	observer.update(func(diagnostic *UpstreamTransportDiagnostic) {
		delivery := ResponsesStreamDeliveryDiagnostic{UsageSource: "missing", TerminalWrite: "not_seen"}
		if diagnostic.StreamDelivery != nil {
			delivery = *diagnostic.StreamDelivery
		}
		delivery.FinishedAt = time.Now().UnixMilli()
		switch {
		case writeErr != nil:
			delivery.DownstreamStatus = "write_failed"
			delivery.WriteError = security.SafeTruncate(security.MaskSensitiveData(writeErr.Error()), 256)
		case delivery.TerminalWrite == "flushed" || delivery.GatewayWrite == "flushed":
			// A client may close immediately after consuming the terminal.
			// Retain the cancellation timestamp without reclassifying that write.
			delivery.DownstreamStatus = "write_flushed"
		case ctxErr != nil:
			delivery.DownstreamStatus = "client_canceled"
		case delivery.TerminalWrite == "accepted":
			delivery.DownstreamStatus = "write_accepted"
		case delivery.TerminalWrite == "buffered":
			delivery.DownstreamStatus = "buffered"
		default:
			delivery.DownstreamStatus = "terminal_not_written"
		}
		if ctxErr != nil && delivery.CancelObservedAt == 0 {
			delivery.CancelObservedAt = time.Now().UnixMilli()
		}
		diagnostic.StreamDelivery = &delivery
	})
}
