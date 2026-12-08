package proxy

import "github.com/tidwall/gjson"

// ObserveSafetyBufferingStatus reads only lifecycle-envelope booleans. Some
// upstreams send the flag only at creation; an omitted later field must not
// erase it. An explicit later value replaces the previous observation.
func ObserveSafetyBufferingStatus(previous, eventType string, payload []byte) string {
	switch eventType {
	case "response.created", "response.in_progress", "response.completed", "response.failed", "response.incomplete":
	default:
		return previous
	}
	if !gjson.ValidBytes(payload) {
		return previous
	}
	value := gjson.GetBytes(payload, "safety_buffering")
	switch {
	case !value.Exists():
		if previous == "" && (eventType == "response.completed" || eventType == "response.failed" || eventType == "response.incomplete") {
			return "missing"
		}
		return previous
	case value.Type == gjson.False:
		return "false"
	case value.Type == gjson.True:
		return "true"
	default:
		return "invalid"
	}
}
