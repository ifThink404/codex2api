package proxy

import "strings"

// Only called at the admin error boundary. Reuse already captured small
// metadata, never rescan/copy the request body or expose identity field values.
// Fixed source/field lists bound both work and output size.
func appendSessionConflictDiagnostic(info map[string]string, state *usageRequestDiagnostics) map[string]string {
	if state == nil || state.Resolved == nil || state.Resolved.AccountRouting != "metadata_conflict" {
		return info
	}
	if info == nil {
		info = make(map[string]string)
	}
	info["session_identity.conflict_reason"] = state.Resolved.IdentityConflictReason
	for _, source := range []string{
		"headers", "body", "turn_metadata_header", "client_metadata",
		"client_metadata.x-codex-turn-metadata", "client_metadata.x_codex_turn_metadata",
		"client_metadata.client_metadata", "response.client_metadata",
	} {
		for _, field := range []string{
			"Session-Id", "Session_id", "Thread-Id", "X-Client-Request-Id", "X-Codex-Window-Id", "X-Codex-Parent-Thread-Id", "X-Codex-Forked-From-Thread-Id",
			"session_id", "thread_id", "client_request_id", "x-client-request-id", "x_client_request_id",
			"window_id", "x-codex-window-id", "x_codex_window_id", "parent_thread_id", "forked_from_thread_id",
			"thread_source", "request_kind", "subagent_kind", "prompt_cache_key", "metadata_status",
		} {
			value := strings.TrimSpace(state.Incoming[source][field])
			if value != "" {
				info["session_identity."+source+"."+field+".hash"] = hashRiskIdentity(normalizeSessionGraphValue(value))
			}
		}
	}
	return info
}
