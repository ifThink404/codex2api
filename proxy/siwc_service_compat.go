package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const siwcSessionBusyCode = "session_connection_busy"
const siwcSessionBusyMessage = "当前会话仍有请求执行，等待连接超时。请等待上一条请求结束后重试。"

func siwcSessionBusyError() error {
	return &Error{HTTPStatus: http.StatusConflict, Type: ErrorTypeInvalidRequest, Code: siwcSessionBusyCode, Message: siwcSessionBusyMessage}
}

func isSIWCSessionBusy(err error) bool {
	var failure *Error
	return errors.As(err, &failure) && failure.Code == siwcSessionBusyCode
}

func recordSIWCSessionBusy(ctx context.Context) error {
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		binding.queueTimedOut.Store(true)
	}
	return siwcSessionBusyError()
}

func siwcSessionBusyForRequest(c *gin.Context) *api.APIError {
	if c == nil || c.Request == nil {
		return nil
	}
	binding, _ := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
	if binding == nil || !binding.queueTimedOut.Load() {
		return nil
	}
	return api.NewAPIError(siwcSessionBusyCode, siwcSessionBusyMessage, api.ErrorTypeInvalidRequest)
}

// The producer may be blocked in Pipe.Write rather than a context-aware read.
// Bind cancellation to the pipe as well; normal completion unregisters it.
func closeSIWCPipeOnCancel(ctx context.Context, writer *io.PipeWriter) func() bool {
	return context.AfterFunc(ctx, func() { _ = writer.CloseWithError(ctx.Err()) })
}

// Configuration records alter subsequent inference controls, not conversation
// text. Fold only understood fields in order, and keep opaque business data intact.
func adaptSIWCConfiguration(root map[string]json.RawMessage, input []json.RawMessage, history [][]json.RawMessage, diag *siwcRequestAdaptation, validatedHistory bool) ([]json.RawMessage, error) {
	full := input
	fullValidated := true
	if len(history) > 0 {
		full = history[0]
		fullValidated = validatedHistory
	}
	for _, raw := range full {
		if siwcInputField(raw, "type", fullValidated).String() != "configuration_update" {
			continue
		}
		var item map[string]json.RawMessage
		if json.Unmarshal(raw, &item) != nil {
			return nil, ErrBadRequest("Invalid configuration_update")
		}
		for key := range item {
			if key != "type" && key != "reasoning" {
				return nil, ErrBadRequest("configuration_update contains an unsupported setting; send supported inference controls at the request root")
			}
		}
		var update map[string]json.RawMessage
		if json.Unmarshal(item["reasoning"], &update) != nil || len(update) == 0 {
			return nil, ErrBadRequest("configuration_update requires reasoning.effort")
		}
		for key, value := range update {
			parsed := gjson.ParseBytes(value)
			if key == "context" && parsed.Type == gjson.String {
				continue
			}
			if key != "effort" || parsed.Type != gjson.String {
				return nil, ErrBadRequest("configuration_update supports only reasoning.effort")
			}
			switch strings.ToLower(strings.TrimSpace(parsed.String())) {
			case "none", "minimal", "low", "medium", "high", "xhigh", "max", "disabled", "persistent":
			default:
				return nil, ErrBadRequest("Invalid configuration_update reasoning.effort")
			}
		}
		var reasoning map[string]json.RawMessage
		if len(root["reasoning"]) > 0 && string(root["reasoning"]) != "null" {
			if json.Unmarshal(root["reasoning"], &reasoning) != nil {
				return nil, ErrBadRequest("reasoning must be an object")
			}
		}
		if reasoning == nil {
			reasoning = make(map[string]json.RawMessage)
		}
		normalizedEffort := strings.ToLower(strings.TrimSpace(gjson.ParseBytes(update["effort"]).String()))
		reasoning["effort"], _ = json.Marshal(normalizedEffort)
		root["reasoning"], _ = json.Marshal(reasoning)
		diag.configurationPersistent = normalizedEffort == "disabled" || normalizedEffort == "persistent"
	}
	out := make([]json.RawMessage, 0, len(input))
	for _, raw := range input {
		if siwcInputField(raw, "type", true).String() == "configuration_update" {
			diag.removedField("input.configuration_update (applied reasoning.effort)")
			continue
		}
		out = append(out, raw)
	}
	return out, nil
}
