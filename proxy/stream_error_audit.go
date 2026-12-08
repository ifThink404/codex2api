package proxy

import (
	"context"
	"fmt"
	"strings"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
)

type streamErrorRecord struct {
	requestID    string
	statusSource string
	attempt      int
}

// Finalize once per HTTP request / WS turn, after retry decisions and usage.
// Reuse bounded facts already captured by the usage logger. Never inspect the
// streamed body or invoke the error observer, scheduler or account health logic.
func (handler *Handler) finishStreamErrorAudit(ctx *gin.Context) {
	state := serviceErrorAuditForRequest(ctx)
	if state == nil || !state.streamAuditFinished.CompareAndSwap(false, true) {
		return
	}
	state.usageMu.Lock()
	status, stream := state.finalUsageStatus, state.finalUsageStream
	detail := streamErrorRecord{requestID: state.finalUsageRequestID, statusSource: "final_usage", attempt: state.finalUsageAttempt}
	observedStatus, observedError := state.observedStatus, state.observedError
	state.usageMu.Unlock()
	if status == 0 && observedStatus >= 400 {
		status, detail.statusSource = observedStatus, "error_observer"
	}
	// Buffered commit failures may return before usage is written. Generation
	// may also have completed successfully while delivery failed. This is an
	// audit-only result: never change billing or account-health inputs.
	var deliveryFailure *api.APIError
	if status < 400 {
		if delivery := failedStreamDelivery(ctx.Request.Context()); delivery != nil {
			status, stream, detail.statusSource = logStatusClientClosed, true, "stream_delivery"
			message := "下游请求在响应交付完成前取消"
			if delivery.WriteError != "" {
				message = "写回下游失败: " + delivery.WriteError
			}
			deliveryFailure = api.NewAPIError("client_disconnected", message, api.ErrorTypeServer)
		}
	}
	// A WS handshake is not a turn result. Do not rewrite its HTTP access status.
	if !state.websocket && status >= 200 && status <= 599 {
		ctx.Set(AccessLogStatusContextKey, status)
	}
	streamFailure := state.websocket || strings.Contains(ctx.Writer.Header().Get("Content-Type"), "text/event-stream") ||
		stream && (status == logStatusClientClosed || status == logStatusUpstreamStreamBreak)
	if status < 400 || status > 599 || !streamFailure {
		return
	}
	failure := deliveryFailure
	if failure == nil {
		failure, _ = sessionErrorDetails(ctx, state, status, observedError)
	}
	if string(failure.Code) == fmt.Sprintf("http_%d", status) {
		switch status {
		case logStatusUpstreamStreamBreak:
			failure.Code = api.ErrorCode(ErrorCodeUpstreamStreamBreak)
		case logStatusClientClosed:
			failure.Code = "client_disconnected"
		default:
			failure.Code = "stream_failed"
		}
	}
	if failure.Type == "" {
		failure.Type = api.ErrorTypeUpstream
	}
	handler.recordServiceErrorEvent(ctx, status, failure, &detail)
}

// Stream-delivery snapshots are immutable. Read only the current attempt's
// final labels; copying/serializing the full transport trace is unnecessary.
func failedStreamDelivery(ctx context.Context) *ResponsesStreamDeliveryDiagnostic {
	audit := upstreamTraceFromContext(ctx)
	if audit == nil {
		return nil
	}
	audit.mu.Lock()
	defer audit.mu.Unlock()
	if audit.current == nil || audit.current.transport.StreamDelivery == nil {
		return nil
	}
	delivery := audit.current.transport.StreamDelivery
	if delivery.DownstreamStatus == "write_failed" || delivery.DownstreamStatus == "client_canceled" || delivery.GatewayWrite == "failed" {
		return delivery
	}
	return nil
}
