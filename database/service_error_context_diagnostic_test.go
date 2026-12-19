package database

import (
	"encoding/json"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func TestServiceErrorSearchContextBoundsAndSnapshot(t *testing.T) {
	input := ServiceErrorEvent{DiagnosticVersion: 1, DiagnosticCause: strings.Repeat("x", 500), SearchInput: &SearchInputDiagnostic{Reason: strings.Repeat("x", 100), ItemIndex: 2, ItemType: "reasoning", Action: "rejected"}}
	out := normalizeServiceError(input)
	input.SearchInput.ItemType = "changed"
	require.Equal(t, "reasoning", out.SearchInput.ItemType)
	require.LessOrEqual(t, len(out.SearchInput.Reason), 64)
	require.LessOrEqual(t, len(out.DiagnosticCause), 192)
	raw, err := json.Marshal(out)
	require.NoError(t, err)
	var restored ServiceErrorEvent
	require.NoError(t, json.Unmarshal(raw, &restored))
	require.Equal(t, out.SearchInput, restored.SearchInput)
}

func TestServiceErrorGroupingSeparatesSearchDiagnosticCause(t *testing.T) {
	event := ServiceErrorEvent{Code: "bad_request", Message: "same generic message"}
	legacy := serviceErrorGroupKey(event)
	event.DiagnosticCause = "search_input:unsupported_item_type:unknown"
	first := serviceErrorGroupKey(event)
	require.NotEqual(t, legacy, first)
	event.SearchInput = &SearchInputDiagnostic{ItemIndex: 3, ItemType: "unknown"}
	require.Equal(t, first, serviceErrorGroupKey(event), "item positions do not split the same cause")
	event.DiagnosticCause = "search_input:encrypted_history_requires_commands:reasoning"
	require.NotEqual(t, first, serviceErrorGroupKey(event))
}
