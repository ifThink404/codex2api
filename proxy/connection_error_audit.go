package proxy

import "strings"

// Fixed gateway codes only: no error-text/body scan and no classification of
// arbitrary upstream 503s as local connection failures.
func connectionServiceErrorCode(code string) bool {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "siwc_connection_queue_timeout", "upstream_connection_timeout", "upstream_connection_error", "session_connection_busy", "session_capacity_busy", "siwc_agent_unavailable":
		return true
	default:
		return false
	}
}
