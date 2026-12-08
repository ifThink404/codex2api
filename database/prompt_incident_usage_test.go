package database

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPromptIncidentUsageCorrelationUsesRequestAndCaller(t *testing.T) {
	db := newGrokStateTestDB(t)
	for _, input := range []*UsageLogInput{
		{RequestID: "request-cy", APIKeyID: 12, AttemptIndex: 1, SessionIDPrefix: "abcdef12", SessionIDPrefixSource: "upstream"},
		{RequestID: "request-cy", APIKeyID: 12, AttemptIndex: 2, SessionIDPrefix: "12345678", SessionIDPrefixSource: "generated", RequestDiagnostics: `{"prompt_session":{"id":"12345678-local","source":"generated","lock_enabled":true,"lock_result":"locked"}}`},
		{RequestID: "request-cy", APIKeyID: 99, AttemptIndex: 1, SessionIDPrefix: "99999999"},
	} {
		input.Endpoint, input.Model, input.StatusCode = "/v1/responses", "model", 400
		require.NoError(t, db.InsertUsageLog(t.Context(), input))
	}
	db.FlushUsageLogs()
	waitUsageLogExportFixtureRows(t, db, 3)
	incident := &PromptPolicyIncident{RequestCorrelationID: "request-cy", APIKeyID: 12, AttemptIndex: 1}
	old, err := db.GetPromptIncidentUsageCorrelation(t.Context(), incident)
	require.NoError(t, err)
	require.Equal(t, "abcdef12", old.SessionIDPrefix)
	require.Equal(t, "upstream", old.SessionIDPrefixSource)
	require.Nil(t, old.PromptSession, "never invent a historical security identity")
	incident.AttemptIndex = 2
	current, err := db.GetPromptIncidentUsageCorrelation(t.Context(), incident)
	require.NoError(t, err)
	require.Equal(t, "12345678", current.SessionIDPrefix)
	require.Equal(t, "locked", current.PromptSession.LockResult)
	incident.APIKeyID = 77
	_, err = db.GetPromptIncidentUsageCorrelation(t.Context(), incident)
	require.ErrorIs(t, err, sql.ErrNoRows)
	incident.RequestCorrelationID = ""
	missing, err := db.GetPromptIncidentUsageCorrelation(t.Context(), incident)
	require.NoError(t, err)
	require.Nil(t, missing)
}
