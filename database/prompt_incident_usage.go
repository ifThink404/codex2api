package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/codex2api/security/promptfilter"
)

type PromptIncidentUsageCorrelation struct {
	LinkSource            string                   `json:"link_source"`
	ClientUA              string                   `json:"client_ua,omitempty"`
	UpstreamUA            string                   `json:"upstream_ua,omitempty"`
	LogID                 int64                    `json:"log_id"`
	SessionIDPrefix       string                   `json:"session_id_prefix,omitempty"`
	SessionIDPrefixSource string                   `json:"session_id_prefix_source,omitempty"`
	PromptSession         *PromptSessionDiagnostic `json:"prompt_session,omitempty"`
}

// Read only on an administrator's detail request. The existing request_id
// index bounds this lookup; no joins/scans are added to inference traffic.
func (db *DB) GetPromptIncidentUsageCorrelation(ctx context.Context, incident *PromptPolicyIncident) (*PromptIncidentUsageCorrelation, error) {
	if incident == nil || (strings.TrimSpace(incident.RequestCorrelationID) == "" && incident.IncidentID == "") {
		return nil, nil
	}
	result := &PromptIncidentUsageCorrelation{}
	var payload string
	exact := `CASE WHEN prompt_policy_incident_id=$4 AND $4<>'' THEN 0 WHEN COALESCE(prompt_policy_incident_id,'')='' AND attempt_index=$3 AND account_id=$5 THEN 1 ELSE 2 END`
	var match int
	err := db.conn.QueryRowContext(ctx, `SELECT id, COALESCE(session_id_prefix, ''), COALESCE(session_id_prefix_source, ''), COALESCE(request_diagnostics, ''), COALESCE(client_user_agent,''), COALESCE(upstream_user_agent,''), `+exact+`
		FROM usage_logs WHERE api_key_id=$2 AND ((prompt_policy_incident_id=$4 AND $4<>'') OR (request_id=$1 AND request_id<>''))
		ORDER BY `+exact+`, id DESC LIMIT 1`, incident.RequestCorrelationID, incident.APIKeyID, incident.AttemptIndex, incident.IncidentID, incident.AccountID).
		Scan(&result.LogID, &result.SessionIDPrefix, &result.SessionIDPrefixSource, &payload, &result.ClientUA, &result.UpstreamUA, &match)
	if err != nil {
		return nil, err
	}
	result.LinkSource = []string{"incident", "attempt", "request_only"}[match]
	if match == 2 {
		result.ClientUA = ""
		result.UpstreamUA = ""
	}
	result.ClientUA, _ = promptfilter.IncidentExcerpt(result.ClientUA, 512)
	result.UpstreamUA, _ = promptfilter.IncidentExcerpt(result.UpstreamUA, 512)
	var diagnostic struct {
		PromptSession *PromptSessionDiagnostic `json:"prompt_session"`
	}
	if json.Unmarshal([]byte(payload), &diagnostic) == nil {
		result.PromptSession = diagnostic.PromptSession
	}
	return result, nil
}

type IncidentAttempt struct {
	Index      int    `json:"attempt"`
	AccountID  int64  `json:"account_id"`
	Status     int    `json:"status"`
	IncidentID string `json:"incident_id,omitempty"`
	UsageID    int64  `json:"usage_id,omitempty"`
}

// Link via an exact incident or a request ID within the same API key. A
// session, fingerprint or nearby timestamp can belong to unrelated requests.
func (db *DB) IncidentAttempts(ctx context.Context, i *PromptPolicyIncident) ([]IncidentAttempt, bool, error) {
	return incidentAttempts(ctx, db.conn, i)
}
func incidentAttempts(ctx context.Context, conn interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, i *PromptPolicyIncident) ([]IncidentAttempt, bool, error) {
	rows, err := conn.QueryContext(ctx, `WITH hits AS (
	 SELECT incident_id,attempt_index,account_id,status_code FROM prompt_policy_incidents WHERE incident_id=$1 OR
	 (api_key_id=$2 AND request_correlation_id=$3 AND $3<>'')
	), linked AS (
	 SELECT id,attempt_index,account_id,status_code,prompt_policy_incident_id FROM usage_logs WHERE api_key_id=$2 AND (
	 prompt_policy_incident_id IN (SELECT incident_id FROM hits) OR (request_id<>'' AND (request_id=$3 OR request_id IN
	 (SELECT request_id FROM usage_logs WHERE api_key_id=$2 AND prompt_policy_incident_id IN (SELECT incident_id FROM hits) AND request_id<>'')))))
	SELECT * FROM (SELECT COALESCE(attempt_index,0) AS attempt,COALESCE(account_id,0) AS account,COALESCE(status_code,0),COALESCE(prompt_policy_incident_id,''),id AS log_id FROM linked
	 UNION ALL SELECT COALESCE(h.attempt_index,0),COALESCE(h.account_id,0),COALESCE(h.status_code,0),h.incident_id,0 FROM hits h WHERE NOT EXISTS
	 (SELECT 1 FROM linked u WHERE u.prompt_policy_incident_id=h.incident_id OR (COALESCE(u.prompt_policy_incident_id,'')='' AND u.account_id=h.account_id AND u.attempt_index=h.attempt_index))) q
	 ORDER BY attempt,log_id LIMIT 33`, i.IncidentID, i.APIKeyID, i.RequestCorrelationID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var attempts []IncidentAttempt
	for rows.Next() {
		var a IncidentAttempt
		if err := rows.Scan(&a.Index, &a.AccountID, &a.Status, &a.IncidentID, &a.UsageID); err != nil {
			return nil, false, err
		}
		attempts = append(attempts, a)
	}
	if len(attempts) > 32 {
		return attempts[:32], true, rows.Err()
	}
	return attempts, false, rows.Err()
}
