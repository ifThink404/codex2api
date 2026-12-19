package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/codex2api/internal/perfmon"
	"github.com/codex2api/internal/upstreamprivacy"
	"net/http"
	"regexp"
	"strings"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// Retained only to recognize legacy projections in diagnostic capture.
const publicUpstreamFailureMessage = "上游请求失败，请稍后重试。"

var publicErrorParam = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\[\]]{0,127}$`)

func publicProtocolError(c *gin.Context, raw json.RawMessage) json.RawMessage {
	body, _ := json.Marshal(map[string]json.RawMessage{"error": raw})
	apiErr := publicUpstreamAPIError(c, body, 0, "upstream_error")
	// The SSE projection strips provider details. Recreate only the gateway's
	// fixed replay warning, never an upstream-supplied details object.
	if apiErr != nil && apiErr.Code == responseIDFailureCode {
		apiErr = responseIDFailureAPIError()
	}
	value := gjson.ParseBytes(raw)
	encoded, _ := json.Marshal(apiErr)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(encoded, &fields)
	if param := value.Get("param"); param.Exists() && param.Type == gjson.Null {
		fields["param"] = json.RawMessage("null")
	}
	encoded, _ = json.Marshal(fields)
	return encoded
}

// Canonical fallbacks for errors without an upstream message. Ordinary error
// messages are retained; private words are replaced only on the client copy.
func publicErrorMessage(code string) (string, bool) {
	switch code {
	case siwcSessionBusyCode:
		return siwcSessionBusyMessage, true
	case "context_length_exceeded":
		return "Your input exceeds the context window of this model. Please adjust your input and try again.", true
	case "max_tokens_exceeded":
		return "The request exceeds the model context limit. Reduce the input and retry.", true
	case "previous_response_not_found", "response_not_found", "response_context_unavailable":
		return "The previous response is unavailable. Send the full conversation and retry.", true
	case "invalid_encrypted_content":
		return "Encrypted context is unavailable. Send the full conversation and retry.", true
	case "invalid_request_error", "invalid_request", "invalid_parameter", "invalid_value", "invalid_type", "unsupported_parameter", "missing_required_parameter":
		return "The upstream service rejected the request parameters.", true
	case "invalid_prompt":
		return "The upstream service rejected the prompt.", true
	case "rate_limit_exceeded", "rate_limit_reached", "rate_limit_error", "usage_limit_reached", "insufficient_quota", "account_pool_usage_limit_reached":
		return "The upstream service is temporarily rate limited. Please retry later.", true
	case "slow_down":
		return "The upstream service requested a slower request rate.", true
	case "server_is_overloaded":
		return "Selected model is at capacity. Please try a different model.", true
	case codexEmptyIncompleteErrorCode:
		return codexEmptyIncompleteErrorMessage, true
	case "upstream_timeout":
		return "The upstream request timed out. Please retry later.", true
	case "upstream_stream_break":
		return "The upstream response was interrupted. Please retry.", true
	case "model_not_found", "unsupported_model":
		return "The requested model is unavailable.", true
	case "account_pool_deactivated", "deactivated_workspace":
		return "No available account in the pool (upstream workspace deactivated), please retry later", true
	case "invalid_auth", "authentication_error", "permission_denied", "insufficient_permissions", "missing_scope":
		return "The upstream service could not authorize this request.", true
	case "upstream_forbidden":
		return "Upstream access was denied (HTTP 403).", true
	}
	return "", false
}

// publicUpstreamPolicyAPIError rebuilds warnings from explicit policy codes and
// gateway-owned state only. An empty code is for terminal paths that already
// classified the upstream failure but no longer carry its original JSON.
func publicUpstreamPolicyAPIError(c *gin.Context, code string) *api.APIError {
	var metadata newAPIPolicyDecisionMetadata
	var signed bool
	if decision, ok := newAPIUpstreamCyberPolicyDecision(c); ok &&
		decision.ReasonCode == newAPIUpstreamCyberPolicyReasonCode &&
		decision.EventID == promptGuardPolicyEventID(c) {
		metadata = decision
		signed = decision.Signature != ""
	} else if c != nil {
		if value, ok := c.Get(upstreamPolicyResponseContextKey); ok {
			metadata, _ = value.(newAPIPolicyDecisionMetadata)
		}
	}
	if code == "" && metadata.ReasonCode == newAPIUpstreamCyberPolicyReasonCode {
		code = metadata.UpstreamPolicyCode
	}
	if code != "cyber_policy" && code != "bio_policy" {
		return nil
	}
	result := api.NewAPIError(api.ErrorCode(code), upstreamPolicyUserMessage(code, false), api.ErrorTypeInvalidRequest)
	if metadata.ReasonCode == newAPIUpstreamCyberPolicyReasonCode && metadata.UpstreamPolicyCode == code {
		result.Message = upstreamPolicyUserMessage(code, metadata.ConversationLocked)
		if signed {
			// SSE headers may already be committed. Never trust a provider's
			// alleged policy details, including on repeated public projections.
			result.Details = gin.H{"codex2api_policy": newAPIPolicyDecisionDetails(metadata)}
		}
	}
	return result
}

func publicUpstreamAPIError(c *gin.Context, body []byte, status int, fallbackCode string) *api.APIError {
	source, stage := "upstream_http", "http_response"
	if status == 0 {
		source, stage = "upstream_event", "response_error"
	}
	captureUpstreamErrorDiagnostic(c, body, status, source, stage)
	publishUpstreamErrorHeader(c)
	return normalizePublicUpstreamAPIError(c, body, status, fallbackCode)
}

func normalizePublicUpstreamAPIError(c *gin.Context, body []byte, status int, fallbackCode string) (result *api.APIError) {
	defer func() {
		if result == nil {
			return
		}
		for _, path := range []string{"error", "response.error", "response.status_details.error", "detail", ""} {
			value := gjson.ParseBytes(body)
			if path != "" {
				value = value.Get(path)
			}
			if !value.IsObject() || !value.Get("message").Exists() {
				continue
			}
			switch value.Get("type").String() {
			case "invalid_request_error", "authentication_error", "permission_error", "not_found_error", "rate_limit_error", "server_error", "service_unavailable_error":
				if result.Code != "server_is_overloaded" && result.Code != "slow_down" && !codexCapacityRetryableClientError(result) {
					result.Type = api.ErrorType(value.Get("type").String())
				}
			}
			if param := value.Get("param"); param.Type == gjson.String && publicErrorParam.MatchString(param.String()) && !strings.HasPrefix(strings.ToLower(param.String()), "chatgpt.tokens.") {
				name := param.String()
				result.Param = &name
			}
			break
		}
		result = api.PublicError(result)
	}()
	// These constructors produce gateway-owned messages and details. Never
	// accept a provider's alleged "codex2api_safety" object as trusted metadata.
	if isUpstreamPromptSafetyRefusal(body) {
		return upstreamPromptSafetyAPIError(c, body)
	}
	if isExplicitUpstreamCyberPolicy(body) {
		code := upstreamCyberPolicyCode(responseFailedErrorBody(body))
		return publicUpstreamPolicyAPIError(c, code)
	}
	parsed := gjson.ParseBytes(body)
	if promptSafetyDiagnostic(c) != nil && (parsed.Get("error.code").String() == "invalid_prompt" || parsed.Get("response.error.code").String() == "invalid_prompt") {
		return upstreamPromptSafetyAPIError(c, body)
	}
	if capacityError := codexCapacityErrorForClient(body); capacityError != nil {
		capacityError.Message = publicUpstreamCause(c, capacityError.Message)
		return capacityError
	}
	if !gjson.ValidBytes(body) {
		code := fallbackCode
		if code == "" {
			code = "upstream_error"
			if status >= 400 && status <= 599 {
				code = fmt.Sprintf("upstream_%d", status)
			}
		}
		return api.NewAPIError(api.ErrorCode(code), publicUpstreamFallbackCause(c, body, status, code), api.ErrorTypeUpstream)
	}
	codes := []string{}
	for _, path := range []string{"error", "response.error", "response.status_details.error", "detail", ""} {
		obj := parsed
		if path != "" {
			obj = parsed.Get(path)
		}
		code, message := strings.TrimSpace(obj.Get("code").String()), obj.Get("message").String()
		if code == "" {
			code = strings.TrimSpace(obj.Get("error_code").String())
		}
		if obj.Type == gjson.String {
			message = obj.String()
		}
		if isCodexCapacityCodeOrMessage(code, message) {
			if code != "slow_down" {
				code = "server_is_overloaded"
			}
		}
		// Keep the actionable cause and classification. The deferred public
		// copy changes private words without replacing the whole error.
		if message != "" && !isGenericUpstreamFailureMessage(message) {
			if code == "" {
				code = fallbackCode
			}
			if code == "" {
				code = "upstream_error"
			}
			kind := obj.Get("type").String()
			if kind == "" {
				kind = string(api.ErrorTypeUpstream)
			}
			return api.NewAPIError(api.ErrorCode(upstreamprivacy.Text(code)), publicUpstreamCause(c, message), api.ErrorType(upstreamprivacy.Text(kind)))
		}
		codes = append(codes, code)
	}
	codes = append(codes, fallbackCode)
	for _, code := range codes {
		if code == "" {
			continue
		}
		if message, ok := publicErrorMessage(code); ok {
			errorType := api.ErrorTypeUpstream
			if code == "server_is_overloaded" || code == "slow_down" {
				errorType = "service_unavailable_error"
			}
			return api.NewAPIError(api.ErrorCode(code), message, errorType)
		}
		// A provider code remains useful without a message. Do not let the
		// generic gateway fallback replace its category before word projection.
		return api.NewAPIError(api.ErrorCode(code), publicUpstreamFallbackCause(c, body, status, code), api.ErrorTypeUpstream)
	}
	if status < 400 || status > 599 {
		status = http.StatusBadGateway
	}
	return api.NewAPIError(api.ErrorCode(fmt.Sprintf("upstream_%d", status)), publicUpstreamFallbackCause(c, body, status, ""), api.ErrorTypeUpstream)
}

func publicUpstreamMessage(code string) string {
	if message, ok := publicErrorMessage(code); ok {
		return message
	}
	return publicUpstreamFallbackCause(nil, []byte(`{}`), 0, code)
}

// Run only on the client copy, after retry, billing and safety classification.
// This function is shared by HTTP JSON, SSE, and WebSocket event writers.
func publicResponseErrorPayload(c *gin.Context, data []byte) []byte {
	perfmon.RecordResponseWork(perfmon.ResponsePublicProjection, len(data))
	if upstreamErrorEventPath(data) != "" {
		captureUpstreamErrorDiagnostic(c, data, 0, "upstream_event", "response_error")
	}
	if c == nil || c.Request == nil || !preserveUpstreamSource(c.Request.Context()) {
		data = upstreamprivacy.Bytes(data)
	}
	data = compactResponseJSONLines(data)
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(data) {
		return data
	}
	interesting := false
	var rootFields map[string]json.RawMessage
	var rootDuplicates bool
	if len(data) < 4<<10 {
		// A small streamed delta is cheaper to inspect without allocating a
		// map and decoding every key. Large events use borrowed field views.
		interesting = publicResponseHasControlFields(gjson.Parse(borrowedJSONString(data)))
	} else {
		rootFields, rootDuplicates = responseObjectView(trimmed)
		for key, raw := range rootFields {
			field := privacyField(key)
			container := len(raw) > 0 && (raw[0] == '{' || raw[0] == '[')
			interesting = field == "error" || isTurnStateContainer(key) || ((!responseBusinessNormalizedField(field) || field == "output") && container) || key == "type" && isStandaloneResponseError(gjson.ParseBytes(raw).Str)
			if interesting {
				break
			}
		}
		if rootDuplicates {
			// Inspect every occurrence of duplicate envelopes: overwritten
			// control errors still need projection; ordinary fields stay exact.
			interesting = publicResponseHasControlFields(gjson.Parse(borrowedJSONString(data)))
		}
	}
	if !interesting {
		return data
	}
	var walk func(json.RawMessage, bool, int) json.RawMessage
	walk = func(raw json.RawMessage, control bool, depth int) json.RawMessage {
		if depth > 64 {
			return []byte("null")
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			if len(trimmed) > 0 && trimmed[0] == '[' {
				items := responseArrayView(raw)
				changed := false
				for i, v := range items {
					items[i] = walk(v, control, depth+1)
					changed = changed || !bytes.Equal(v, items[i])
				}
				if !changed {
					return raw
				}
				return marshalResponseArray(items)
			}
			if control && len(trimmed) > 0 && trimmed[0] == '"' {
				var encoded string
				if json.Unmarshal(raw, &encoded) == nil && json.Valid([]byte(encoded)) && (strings.HasPrefix(strings.TrimSpace(encoded), "{") || strings.HasPrefix(strings.TrimSpace(encoded), "[")) {
					out, _ := json.Marshal(string(walk([]byte(encoded), true, depth+1)))
					return out
				}
			}
			return raw
		}
		object, changed := rootFields, rootDuplicates
		if depth != 0 || object == nil {
			object, changed = responseObjectView(raw)
		}
		if depth == 0 && isStandaloneResponseError(gjson.GetBytes(raw, "type").Str) {
			result := map[string]json.RawMessage{"type": object["type"]}
			if errorValue := object["error"]; len(errorValue) != 0 {
				result["error"] = publicProtocolError(c, errorValue)
			} else if nested := object["response"]; gjson.GetBytes(nested, "error").IsObject() {
				result["response"] = walk(nested, false, depth+1)
			} else {
				var fields map[string]json.RawMessage
				_ = json.Unmarshal(publicProtocolError(c, raw), &fields)
				for _, key := range []string{"code", "message", "param"} {
					if v, ok := fields[key]; ok {
						result[key] = v
					}
				}
			}
			for _, key := range []string{"stream_id", "status", "sequence_number"} {
				v := gjson.ParseBytes(object[key])
				if key == "stream_id" && safePublicErrorStreamID(c, v) || key == "status" && v.Type == gjson.Number && v.Int() >= 400 && v.Int() <= 599 || key == "sequence_number" && v.Type == gjson.Number && v.Int() >= 0 {
					result[key] = object[key]
				}
			}
			out, _ := json.Marshal(result)
			return out
		}
		var kind string
		_ = json.Unmarshal(object["type"], &kind)
		for key, v := range object {
			field := privacyField(key)
			if depth == 0 && kind == "response.failed" && key == "stream_id" && !safePublicErrorStreamID(c, gjson.ParseBytes(v)) {
				delete(object, key)
				changed = true
				continue
			}
			if !control && (responseOpaqueNormalizedField(kind, field) || responseToolErrorNormalizedField(kind, field)) {
				continue
			}
			if !control && key == "moderation" {
				continue
			} // its input/output error union is not a transport event
			if field == "error" && string(v) != "null" {
				object[key] = publicProtocolError(c, v)
				changed = changed || !bytes.Equal(v, object[key])
				continue
			}
			object[key] = walk(v, control || (field != "response" && field != "item" && field != "part" && field != "output"), depth+1)
			changed = changed || !bytes.Equal(v, object[key])
		}
		if !changed {
			return raw
		}
		return marshalResponseObject(object)
	}
	result := []byte(walk(data, false, 0))
	if c != nil && isResponsesWebSocketUpgradeRequest(c.Request) {
		result = protectedUpstreamErrorWS(c, result)
	}
	return result
}

func safePublicErrorStreamID(c *gin.Context, value gjson.Result) bool {
	return value.Type == gjson.String && len(value.Str) <= 256 && publicUpstreamCause(c, value.Str) == value.Str
}

func isStandaloneResponseError(kind string) bool {
	return kind == "error" || kind == "response.error"
}

func publicResponseHasControlFields(parsed gjson.Result) bool {
	interesting := false
	parsed.ForEach(func(k, v gjson.Result) bool {
		key := k.String()
		field := privacyField(key)
		interesting = field == "error" || isTurnStateContainer(key) || ((!responseBusinessNormalizedField(field) || field == "output") && (v.IsObject() || v.IsArray())) || key == "type" && isStandaloneResponseError(v.Str)
		return !interesting
	})
	return interesting
}
