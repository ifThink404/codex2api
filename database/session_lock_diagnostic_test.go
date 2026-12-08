package database

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSessionLockDiagnosticsAreBoundedAndDetached(t *testing.T) {
	diagnostics := make([]SessionLockCheckDiagnostic, 12)
	for i := range diagnostics {
		diagnostics[i] = SessionLockCheckDiagnostic{Kind: "cyber", Stage: "resolve_ancestry", Result: "blocked", Cause: strings.Repeat("x", 200)}
	}
	event := normalizeServiceError(ServiceErrorEvent{SessionLockChecks: diagnostics})
	diagnostics[0].Result = "changed"
	require.Len(t, event.SessionLockChecks, 8)
	require.Equal(t, "blocked", event.SessionLockChecks[0].Result)
	require.LessOrEqual(t, len(event.SessionLockChecks[0].Cause), 64)
	raw, err := json.Marshal(event)
	require.NoError(t, err)
	var decoded ServiceErrorEvent
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, event.SessionLockChecks, decoded.SessionLockChecks)
}
