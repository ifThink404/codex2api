package proxy

import (
	"context"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Apply the alternate terminal spelling only to SW compaction and search.
// Never alter the native relay or an ordinary inference stream.
func (d siwcRequestAdaptation) compactOrSearch(ctx context.Context) bool {
	return d.CompactionMode != "" || d.hostedWebSearch || isSIWCStandaloneSearch(ctx)
}

func swAlternateTerminal(kind string) bool {
	switch kind {
	case "response.done", "response.canceled", "response.cancelled":
		return true
	}
	return false
}

// A wire terminal retires the active read. Only a successful response may
// enter the normal output/usage/checkpoint validation path.
func swAlternateTerminalData(kind string, data []byte) []byte {
	const invalid = `{"type":"response.failed","response":{"status":"failed","error":{"type":"upstream_error","code":"upstream_stream_break","message":"Invalid upstream terminal event"}}}`
	const canceled = `{"type":"response.failed","response":{"status":"failed","error":{"type":"upstream_error","code":"upstream_canceled","message":"Upstream response canceled"}}}`
	if !gjson.ValidBytes(data) || responseJSONKind(data) != '{' {
		return []byte(invalid)
	}
	event, dup := responseObjectView(data)
	if dup {
		return []byte(invalid)
	}
	if kind == "response.canceled" || kind == "response.cancelled" {
		return []byte(canceled)
	}
	if responseJSONKind(event["response"]) != '{' {
		return []byte(invalid)
	}
	response, dup := responseObjectView(event["response"])
	if dup {
		return []byte(invalid)
	}
	for _, field := range [][]byte{event["error"], response["error"]} {
		if responseJSONKind(field) == '{' {
			return responsesFailedFromStandaloneError(data)
		}
		if len(field) > 0 && responseJSONKind(field) != 'n' {
			return []byte(invalid)
		}
	}
	status := gjson.ParseBytes(response["status"])
	target := "response.completed"
	switch status.Str {
	case "canceled", "cancelled":
		return []byte(canceled)
	case "incomplete":
		target = "response.incomplete"
	case "", "completed":
		if status.Exists() && status.Type != gjson.String {
			return []byte(invalid)
		}
		if v := response["incomplete_details"]; len(v) > 0 && responseJSONKind(v) != 'n' {
			target = "response.incomplete"
		}
	default:
		return []byte(invalid)
	}
	out, err := sjson.SetBytes(data, "type", target)
	if err != nil {
		return []byte(invalid)
	}
	return out
}
