package codextransport

import (
	"sort"
	"strings"

	fhttp "github.com/bogdanfinn/fhttp"
)

// The Rust HeaderMap preserves insertion order. Keep the Codex request-building
// order explicitly instead of letting Go's map iteration/alphabetical writer
// choose it. Unknown extension headers retain deterministic ordering at the end.
var codexHeaderOrder = []string{
	"x-codex-beta-features", "x-codex-window-id", "x-codex-turn-state", "x-codex-turn-metadata",
	"x-client-request-id", "session-id", "thread-id", "session_id", "conversation_id",
	"x-codex-parent-thread-id", "x-codex-window", "x-codex-window-number", "x-codex-client-id",
	"accept", "content-type", "content-encoding", "authorization", "chatgpt-account-id", "openai-beta",
	"originator", "user-agent", "version", "accept-encoding", "content-length",
}

var knownCodexHeaders = func() map[string]bool {
	names := make(map[string]bool, len(codexHeaderOrder))
	for _, name := range codexHeaderOrder {
		names[name] = true
	}
	return names
}()

func requestHeaderOrder(headers fhttp.Header) []string {
	order := make([]string, 0, len(headers)+2)
	for _, name := range codexHeaderOrder {
		if _, ok := headers[name]; ok {
			order = append(order, name)
		}
	}
	var extra []string
	for name := range headers {
		if !knownCodexHeaders[name] {
			extra = append(extra, strings.ToLower(name))
		}
	}
	sort.Strings(extra)
	order = append(order, extra...)
	// fhttp derives this from the body after RoundTrip, as the last default.
	if _, ok := headers["content-length"]; !ok {
		order = append(order, "content-length")
	}
	return order
}
