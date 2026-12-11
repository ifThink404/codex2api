package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

// The insert is in the incident transaction. ON DELETE CASCADE follows the same
// retention and individual deletion policy as the parent, including retries.
const incidentAuditSchema = `CREATE TABLE IF NOT EXISTS prompt_incident_audit (
 incident_id TEXT PRIMARY KEY REFERENCES prompt_policy_incidents(incident_id) ON DELETE CASCADE,
 ua_family TEXT NOT NULL, ua_version TEXT NOT NULL, os TEXT NOT NULL, ua_state TEXT NOT NULL,
 request_type TEXT NOT NULL, registration TEXT NOT NULL, route TEXT NOT NULL, proxy_node TEXT NOT NULL,
 region TEXT NOT NULL, gateway TEXT NOT NULL, evidence_kind TEXT NOT NULL, has_tools BOOLEAN NOT NULL,
 truncated BOOLEAN NOT NULL, detail TEXT NOT NULL, evidence TEXT NOT NULL)`

type IncidentAudit struct {
	ClientUATruncated   bool   `json:"client_ua_truncated,omitempty"`
	UpstreamUATruncated bool   `json:"upstream_ua_truncated,omitempty"`
	ClientUA            string `json:"client_ua,omitempty"`
	UpstreamUA          string `json:"upstream_ua,omitempty"`
	UASource            string `json:"ua_source"`
	UAState             string `json:"ua_state"`
	UAFamily            string `json:"ua_family,omitempty"`
	UAVersion           string `json:"ua_version,omitempty"`
	OS                  string `json:"os,omitempty"`
	Originator          string `json:"originator,omitempty"`
	RequestType         string `json:"request_type,omitempty"`
	ThreadSource        string `json:"thread_source,omitempty"`
	Registration        string `json:"registration,omitempty"`
	Route               string `json:"route,omitempty"`
	ProxyID             int64  `json:"proxy_id,omitempty"`
	ProxyNode           string `json:"proxy_node,omitempty"`
	EgressKind          string `json:"egress_kind,omitempty"`
	PublicIPStatus      string `json:"public_ip_status,omitempty"`
	Region              string `json:"region,omitempty"`
	Gateway             string `json:"gateway,omitempty"`
	RuleVersion         string `json:"rule_version,omitempty"`
	UpstreamRequestID   string `json:"upstream_request_id,omitempty"`
	EvidenceKind        string `json:"evidence_kind"`
	HasTools            bool   `json:"has_tools"`
	Truncated           bool   `json:"truncated"`
}

func (a *IncidentAudit) byteSize() int {
	if a == nil {
		return 0
	}
	return 384 + len(a.ClientUA) + len(a.UpstreamUA) + len(a.UASource) + len(a.UAState) + len(a.UAFamily) + len(a.UAVersion) + len(a.OS) + len(a.Originator) + len(a.RequestType) + len(a.ThreadSource) + len(a.Registration) + len(a.Route) + len(a.ProxyNode) + len(a.EgressKind) + len(a.PublicIPStatus) + len(a.Region) + len(a.Gateway) + len(a.RuleVersion) + len(a.UpstreamRequestID) + len(a.EvidenceKind)
}
func persistIncidentAudit(ctx context.Context, tx *sql.Tx, i PromptPolicyIncidentInput) error {
	a := *i.Audit
	if a.byteSize() > 16*1024 {
		// A malformed optional snapshot must not roll back the existing incident.
		a = IncidentAudit{UASource: "unknown", UAState: "unknown", RequestType: "unknown", EvidenceKind: a.EvidenceKind, HasTools: a.HasTools, Truncated: true}
		if len(a.EvidenceKind) > 64 {
			a.EvidenceKind = "not_recorded"
		}
	}
	if len(i.RequestEvidenceJSON) > 24*1024 || !json.Valid([]byte(i.RequestEvidenceJSON)) {
		a.EvidenceKind, a.HasTools, a.Truncated = "body_unavailable", false, true
		i.RequestEvidenceJSON = `{"kind":"body_unavailable","truncated":true}`
	}
	// Historical gateway observation for this exact grant, never a current
	// account default or observation recorded after the event.
	if a.Registration != "" && a.Gateway == "" {
		var host string
		err := tx.QueryRowContext(ctx, `SELECT host FROM siwc_gateway_observations WHERE registration_id=$1 AND account_id=$2 AND observed_ns<=$3`, a.Registration, i.AccountID, i.ObservedAt.UnixNano()).Scan(&host)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		a.Gateway = host
	}
	if a.ProxyID > 0 {
		var country, region string
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(country_code_override,''),test_country_code,''),COALESCE(NULLIF(region_override,''),test_region,'') FROM proxies WHERE id=$1`, a.ProxyID).Scan(&country, &region)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		a.Region = strings.TrimSpace(country + " " + region)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO prompt_incident_audit(incident_id,ua_family,ua_version,os,ua_state,request_type,registration,route,proxy_node,region,gateway,evidence_kind,has_tools,truncated,detail,evidence)
	VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) ON CONFLICT(incident_id) DO NOTHING`, i.IncidentID, a.UAFamily, a.UAVersion, a.OS, a.UAState, a.RequestType, a.Registration, a.Route, a.ProxyNode, a.Region, a.Gateway, a.EvidenceKind, a.HasTools, a.Truncated, string(raw), i.RequestEvidenceJSON)
	return err
}
func (db *DB) loadIncidentAudit(ctx context.Context, i *PromptPolicyIncident) error {
	var raw string
	err := db.conn.QueryRowContext(ctx, `SELECT detail,evidence FROM prompt_incident_audit WHERE incident_id=$1`, i.IncidentID).Scan(&raw, &i.RequestEvidenceJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.NewDecoder(strings.NewReader(raw)).Decode(&i.Audit)
}
