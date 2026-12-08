package database

import (
	"context"
	"encoding/json"
	"strings"
)

type PromptIncidentUsageCorrelation struct {
	LogID                 int64                    `json:"log_id"`
	SessionIDPrefix       string                   `json:"session_id_prefix,omitempty"`
	SessionIDPrefixSource string                   `json:"session_id_prefix_source,omitempty"`
	PromptSession         *PromptSessionDiagnostic `json:"prompt_session,omitempty"`
}

// Read only on an administrator's detail request. The existing request_id
// index bounds this lookup; no joins/scans are added to inference traffic.
func (db *DB) GetPromptIncidentUsageCorrelation(ctx context.Context, incident *PromptPolicyIncident) (*PromptIncidentUsageCorrelation, error) {
	if incident == nil || strings.TrimSpace(incident.RequestCorrelationID) == "" {
		return nil, nil
	}
	result := &PromptIncidentUsageCorrelation{}
	var payload string
	err := db.conn.QueryRowContext(ctx, `SELECT id, COALESCE(session_id_prefix, ''), COALESCE(session_id_prefix_source, ''), COALESCE(request_diagnostics, '')
		FROM usage_logs WHERE request_id=$1 AND request_id<>'' AND api_key_id=$2
		ORDER BY CASE WHEN attempt_index=$3 THEN 0 ELSE 1 END, id DESC LIMIT 1`, incident.RequestCorrelationID, incident.APIKeyID, incident.AttemptIndex).
		Scan(&result.LogID, &result.SessionIDPrefix, &result.SessionIDPrefixSource, &payload)
	if err != nil {
		return nil, err
	}
	var diagnostic struct {
		PromptSession *PromptSessionDiagnostic `json:"prompt_session"`
	}
	if json.Unmarshal([]byte(payload), &diagnostic) == nil {
		result.PromptSession = diagnostic.PromptSession
	}
	return result, nil
}
