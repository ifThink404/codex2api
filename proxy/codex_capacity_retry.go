package proxy

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const codexCapacityResponsesStreamKey = "codex_capacity_responses_stream"

func codexModelCapacityTerminalMessage(message string) bool {
	message = strings.ToLower(message)
	return strings.Contains(message, "selected model is at capacity") ||
		strings.Contains(message, "model is at capacity. please try a different model") ||
		strings.Contains(message, "model is disabled") || strings.Contains(message, "model has been disabled")
}

// Classification is independent of the public representation. Never replace
// the provider's code/message or invent a retry delay for the client.
func codexCapacityRetryableClientError(err *api.APIError) bool {
	if err == nil {
		return false
	}
	code := strings.ToLower(string(err.Code))
	return code == "slow_down" || code == "server_is_overloaded" && !codexModelCapacityTerminalMessage(err.Message) ||
		code == "rate_limit_exceeded" && strings.HasPrefix(err.Message, "The upstream service is temporarily overloaded.")
}

func codexCapacityFailedEvent(err *api.APIError) gin.H {
	return gin.H{"type": "response.failed", "response": gin.H{
		"created_at": time.Now().Unix(), "status": "failed", "error": err,
	}}
}

func isCodexCapacityCodeOrMessage(code, message string) bool {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "server_is_overloaded", "slow_down":
		return true
	}
	message = strings.ToLower(message)
	return strings.Contains(message, "selected model is at capacity") ||
		strings.Contains(message, "model is at capacity. please try a different model")
}

func codexCapacityErrorForClient(body []byte) *api.APIError {
	if !gjson.ValidBytes(body) {
		return nil
	}
	parsed := gjson.ParseBytes(body)
	for _, path := range []string{"error", "response.error", "response.status_details.error", "detail", ""} {
		object := parsed
		if path != "" {
			object = object.Get(path)
		}
		code := object.Get("code").String()
		message := object.Get("message").String()
		if object.Type == gjson.String {
			message = strings.TrimSpace(object.String())
		}
		if !isCodexCapacityCodeOrMessage(code, message) {
			continue
		}
		if strings.TrimSpace(message) == "" {
			// A missing explanation is not a terminal model-capacity denial.
			// Keep the original code and its retry classification; supply only
			// the public cause implied by that code, without inventing a delay.
			switch strings.ToLower(strings.TrimSpace(code)) {
			case "slow_down":
				message = "The upstream service requested a slower request rate."
			case "server_is_overloaded":
				message = "The upstream service is temporarily overloaded. Please retry later."
			}
		}
		kind := object.Get("type").String()
		if kind == "" {
			kind = "service_unavailable_error"
		}
		result := api.NewAPIError(api.ErrorCode(code), publicUpstreamCause(nil, message), api.ErrorType(kind))
		if param := object.Get("param"); param.Type == gjson.String {
			value := param.String()
			result.Param = &value
		}
		return result
	}
	return nil
}

func codexCapacityRequestError(err error) *api.APIError {
	var upstreamError continuousRetryHTTPError
	if errors.As(err, &upstreamError) {
		return codexCapacityErrorForClient(upstreamError.UpstreamErrorBody())
	}
	return nil
}

func codexCapacityRetryDisabled(body []byte) bool {
	return !CurrentRuntimeSettings().CodexCapacityRetryEnabled && codexCapacityErrorForClient(body) != nil
}

func codexCapacityRequestRetryDisabled(err error) bool {
	return !CurrentRuntimeSettings().CodexCapacityRetryEnabled && codexCapacityRequestError(err) != nil
}

func writeCodexCapacityError(c *gin.Context, body []byte, protocol continuousRetryHTTPProtocol, upstreamStatus ...int) bool {
	capacityError := codexCapacityErrorForClient(body)
	if capacityError == nil {
		return false
	}
	retryable := codexCapacityRetryableClientError(capacityError)
	capacityError.Message = publicUpstreamCause(c, capacityError.Message)
	capacityError = api.PublicError(capacityError)
	status := http.StatusBadRequest
	if retryable {
		status = http.StatusServiceUnavailable
	}
	if len(upstreamStatus) > 0 && upstreamStatus[0] >= 400 && upstreamStatus[0] <= 599 {
		status = upstreamStatus[0]
	}
	var envelope any = api.ErrorResponse{Error: *capacityError}
	if protocol == continuousRetryProtocolAnthropic {
		envelope = gin.H{"type": "error", "error": capacityError}
	}
	if !c.Writer.Written() {
		c.Header("Content-Type", "application/json; charset=utf-8")
		c.JSON(status, envelope)
		return true
	}
	if protocol == continuousRetryProtocolResponses {
		envelope = codexCapacityFailedEvent(capacityError)
	}
	payload, _ := json.Marshal(envelope)
	prefix := "data: "
	if protocol == continuousRetryProtocolAnthropic {
		prefix = "event: error\ndata: "
	}
	_, _ = c.Writer.WriteString(prefix + string(payload) + "\n\n")
	c.Writer.Flush()
	return true
}

func writeCommittedCodexCapacityError(c *gin.Context, protocol continuousRetryHTTPProtocol) bool {
	if c.Request == nil {
		return false
	}
	failure, exists := continuousRetryLastFailure(c.Request.Context())
	return exists && writeCodexCapacityError(c, failure.body, protocol, failure.status)
}

func writeResponseFailedHTTPError(c *gin.Context, status int, body []byte, message string) {
	if writeUpstreamPromptSafetyError(c, body) {
		return
	}
	if writeCodexCapacityError(c, body, continuousRetryProtocolOpenAI, status) {
		return
	}
	c.JSON(status, gin.H{"error": publicUpstreamAPIError(c, body, status, "")})
}
