package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// Lifecycle and metadata can open the public stream before the model starts.
// Track model progress separately for the first-content watchdog.
type responsesStreamProgress struct {
	enabled             bool
	started             bool
	projectedCompaction bool
	silentSW            bool
}

func newResponsesStreamProgress(settings RuntimeSettings, resp *http.Response) responsesStreamProgress {
	info := SIWCResponseDiagnostic(resp)
	return responsesStreamProgress{
		enabled:             earlyResponsesSSEPassthrough(settings),
		projectedCompaction: info != nil && info.projectedCompaction,
		silentSW:            info != nil && (info.projectedCompaction || info.persistent),
	}
}

// This adapter suppresses every raw output-item event. It emits its own
// compaction lifecycle only after validating response.completed. The provenance
// is attached to this local response, never inferred from an inbound field.
func (p *responsesStreamProgress) isProgress(event gjson.Result) bool {
	if p.projectedCompaction && event.Get("type").Str == "response.output_item.added" && event.Get("item.type").Str == "compaction" {
		return true
	}
	return isResponsesModelProgress(event)
}

func isResponsesModelProgress(event gjson.Result) bool {
	nonempty := func(value gjson.Result) bool { return value.Type == gjson.String && value.Str != "" }
	switch event.Get("type").Str {
	case "response.output_item.added", "response.output_item.done":
		item := event.Get("item")
		switch item.Get("type").Str {
		case "reasoning":
			return true
		case "function_call", "custom_tool_call", "mcp_call":
			return nonempty(item.Get("name")) || nonempty(item.Get("arguments")) || nonempty(item.Get("input"))
		case "web_search_call", "file_search_call", "code_interpreter_call", "image_generation_call", "computer_call", "local_shell_call":
			return true
		case "message":
			return contentArrayHasFirstTokenContent(item.Get("content"))
		}
	case "response.reasoning_summary_part.added", "response.reasoning_summary_part.done":
		return event.Get("part.type").Str == "summary_text"
	case "response.content_part.added", "response.content_part.done":
		return contentPartHasFirstTokenContent(event.Get("part"))
	case "response.reasoning_summary_text.delta", "response.reasoning_text.delta",
		"response.reasoning.encrypted_content.delta", "response.output_text.delta", "response.refusal.delta",
		"response.function_call_arguments.delta", "response.custom_tool_call_input.delta", "response.output_audio.delta":
		return nonempty(event.Get("delta"))
	case "response.output_text.done", "response.reasoning_text.done", "response.reasoning_summary_text.done":
		return nonempty(event.Get("text"))
	case "response.reasoning.encrypted_content.done":
		return nonempty(event.Get("encrypted_content"))
	case "response.function_call_arguments.done":
		return nonempty(event.Get("arguments"))
	case "response.custom_tool_call_input.done":
		return nonempty(event.Get("input"))
	case "response.refusal.done":
		return nonempty(event.Get("refusal"))
	case "response.image_generation_call.partial_image":
		return nonempty(event.Get("partial_image_b64")) || nonempty(event.Get("partial_image"))
	}
	return false
}

func (p *responsesStreamProgress) observe(event gjson.Result) bool {
	if !p.enabled || p.started || !p.isProgress(event) {
		return false
	}
	p.started = true
	return true
}

// Flush each public preflight frame even with coalescing enabled. A lifecycle
// frame can commit delivery and loose timing while the model watchdog stays armed.
func (p *responsesStreamProgress) observeFrame(guard *firstTokenTimeoutGuard, eventType string, event gjson.Result) bool {
	firstModelProgress := p.observe(event)
	p.markWatchdog(guard, eventType, firstModelProgress)
	if firstModelProgress || !p.enabled {
		return firstModelProgress
	}
	switch eventType {
	case "response.queued", "response.output_item.added", "response.content_part.added":
		return true
	}
	return isPreContentLifecycleEvent(eventType) || isCodexPreflightSSEEvent(eventType)
}

// A heartbeat or an empty output item must not disarm the timeout while the
// caller is still waiting for the first public model event. Folded thinking
// streams can observe the watchdog before they deliver a frame downstream.
func (p *responsesStreamProgress) markWatchdog(guard *firstTokenTimeoutGuard, eventType string, modelProgress bool) {
	if !p.enabled {
		guard.MarkProgress(eventType)
		return
	}
	if modelProgress || isResponsesTerminalEvent(eventType) || eventType == "error" || eventType == "response.error" ||
		eventType == "response.done" || eventType == "response.cancelled" || eventType == "response.canceled" {
		guard.Stop()
	}
}

// Unlike the legacy deferred writer, a progress-gated preamble cannot spill
// onto the public response when full. Check the serialized size before copying.
func (p *responsesStreamProgress) bufferPreamble(c *gin.Context, pending *bytes.Buffer, data []byte) bool {
	data = publicResponseErrorPayload(c, data)
	comment := upstreamErrorSSEComment(c, data)
	size := len(comment) + len(sseDataPrefix) + len(data) + len(sseDataSuffix)
	if name := responsesSSEEventName(data); name != "" {
		size += len("event: ") + len(name) + 1
	}
	if size > pendingFirstTokenFlushBytes-pending.Len() {
		if state := usageRequestDiagnosticState(c); state != nil {
			kind := gjson.GetBytes(data, "type").Str
			switch kind {
			case "response.created", "response.in_progress", "response.metadata", "response.output_item.added", "response.output_item.done", "response.content_part.added", "response.content_part.done":
			default:
				kind = "other"
			}
			itemType := gjson.GetBytes(data, "item.type").Str
			switch itemType {
			case "", "compaction", "reasoning", "message", "function_call", "function_call_output":
			default:
				itemType = "other"
			}
			state.PreambleOverflow = &responsesPreambleDiagnostic{Event: kind, ItemType: itemType, BufferedBytes: pending.Len(), FrameBytes: size, ProjectedCompaction: p.projectedCompaction}
		}
		return false
	}
	pending.WriteString(comment)
	appendSSEData(pending, data)
	return true
}

type responsesPreambleDiagnostic struct {
	Event               string `json:"event"`
	ItemType            string `json:"item_type,omitempty"`
	BufferedBytes       int    `json:"buffered_bytes"`
	FrameBytes          int    `json:"frame_bytes"`
	ProjectedCompaction bool   `json:"projected_compaction"`
}

const preambleOverflowKind = "response_preamble_overflow"

func preambleOverflowOutcome() streamOutcome {
	return streamOutcome{terminalLocal: true, logStatusCode: http.StatusBadGateway, failureKind: preambleOverflowKind, failureMessage: gjson.GetBytes(responsesPreambleOverflow, "response.error.message").Str}
}

var responsesPreambleOverflow = []byte(`{"type":"response.failed","response":{"status":"failed","status_code":502,"error":{"type":"upstream_error","code":"upstream_stream_break","message":"Upstream Responses preamble exceeds the limit before model progress"}}}`)

// Keep classification and retry diagnostics based on the original event. Only
// the client copy is projected to a terminal failure understood by Responses
// relays that would otherwise forward a standalone error as ordinary data.
func responsesFailedFromStandaloneError(data []byte) []byte {
	event := gjson.ParseBytes(data)
	raw := event.Get("response.error")
	if !raw.IsObject() {
		raw = event.Get("error")
	}
	if !raw.IsObject() {
		raw = event
	}
	failure := map[string]any{"type": "response.failed", "response": map[string]any{"status": "failed", "error": json.RawMessage(raw.Raw)}}
	if seq := event.Get("sequence_number"); seq.Type == gjson.Number && seq.Int() >= 0 {
		failure["sequence_number"] = seq.Int()
	}
	result, err := json.Marshal(failure)
	if err != nil {
		return []byte(`{"type":"response.failed","response":{"status":"failed","error":{"code":"upstream_error","message":"Upstream Responses stream failed"}}}`)
	}
	return result
}
