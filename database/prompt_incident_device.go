package database

import (
	"context"
	"fmt"
	"time"
)

// Keep the partial index, group counts and detail filters on the same predicate.
const promptGroupableDevice = "device_status IN ('original','observed') AND device_key<>''"

// device_key is a domain-separated digest. Empty status is a pre-migration
// event, whereas "missing" is an observed absence on a new CYB incident.
type PromptIncidentDevice struct {
	DeviceKey    string `json:"device_key,omitempty"`
	DeviceSource string `json:"device_source,omitempty"`
	DeviceStatus string `json:"device_status,omitempty"`
}

type PromptDeviceGroup struct {
	Key           string    `json:"key"`
	Requests      int       `json:"requests"`
	SourceStatus  string    `json:"source_status"`
	VerifiedUsers int       `json:"verified_users"`
	Sessions      int       `json:"sessions"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
}

type PromptDevicePage struct {
	Groups            []PromptDeviceGroup `json:"groups"`
	Total             int                 `json:"total"`
	Repeated          int                 `json:"repeated"`
	Requests          int                 `json:"requests"`
	GroupableRequests int                 `json:"groupable_requests"`
	UnresolvedEvents  int                 `json:"unresolved_events"`
}

func (db *DB) ListPromptDeviceGroups(ctx context.Context, q PromptPolicyIncidentQuery) (PromptDevicePage, error) {
	out := PromptDevicePage{Groups: []PromptDeviceGroup{}}
	if q.DeviceFrom.IsZero() || !q.DeviceFrom.Before(q.DeviceUntil) || q.DeviceUntil.Sub(q.DeviceFrom) > 31*24*time.Hour {
		return out, fmt.Errorf("invalid device audit time range")
	}
	if q.Page < 1 {
		q.Page = 1
	}
	if q.PageSize < 1 || q.PageSize > 100 {
		q.PageSize = 20
	}
	sqlText, args := promptDeviceGroupQuery(q)
	rows, err := db.conn.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var g PromptDeviceGroup
		var first, last any
		if err = rows.Scan(&out.Total, &out.Repeated, &out.Requests, &out.GroupableRequests, &out.UnresolvedEvents, &g.Key, &g.SourceStatus, &g.Requests, &g.VerifiedUsers, &g.Sessions, &first, &last); err != nil {
			return out, err
		}
		if g.Key == "" {
			continue
		}
		if g.FirstSeen, err = parseDBTimeValue(first); err != nil {
			return out, err
		}
		if g.LastSeen, err = parseDBTimeValue(last); err != nil {
			return out, err
		}
		out.Groups = append(out.Groups, g)
	}
	return out, rows.Err()
}

func promptDeviceGroupQuery(q PromptPolicyIncidentQuery) (string, []any) {
	where, args := promptPolicyIncidentWhere(q)
	// Materialize only lightweight columns. The original event payload is read
	// through the existing incident API when an administrator opens the group.
	sqlText := `WITH events AS MATERIALIZED (
		SELECT device_key, device_status, created_at, session_hash,
		CAST(COALESCE(api_key_id,0) AS TEXT) || '/' || CASE WHEN COALESCE(request_correlation_id,'')='' THEN 'i/' || incident_id ELSE 'r/' || request_correlation_id END AS request_key,
		CASE WHEN newapi_policy_status IN ('verified','signed_response') AND newapi_platform<>'' AND newapi_user_id<>'' THEN CAST(LENGTH(newapi_platform) AS TEXT) || '/' || newapi_platform || newapi_user_id END AS verified_user
		FROM prompt_policy_incidents` + where + `),
		groups AS MATERIALIZED (SELECT device_key, COUNT(DISTINCT request_key) AS n,
		COUNT(DISTINCT verified_user) AS users, COUNT(DISTINCT NULLIF(session_hash,'')) AS sessions,
		CASE WHEN COUNT(*) FILTER (WHERE device_status='observed')>0 THEN 'observed' ELSE 'original' END AS source_status,
		MIN(created_at) AS first_at, MAX(created_at) AS last_at FROM events WHERE ` + promptGroupableDevice + ` GROUP BY device_key),
		coverage AS (SELECT COUNT(DISTINCT request_key) AS requests,
		COUNT(DISTINCT CASE WHEN ` + promptGroupableDevice + ` THEN request_key END) AS covered,
		COUNT(*) FILTER (WHERE NOT (` + promptGroupableDevice + `)) AS unresolved FROM events),
		totals AS (SELECT COUNT(*) AS total,COUNT(*) FILTER (WHERE n>1) AS repeated FROM groups),
		page AS (SELECT * FROM groups ORDER BY n DESC,last_at DESC,device_key LIMIT $` + fmt.Sprint(len(args)+1) + ` OFFSET $` + fmt.Sprint(len(args)+2) + `)
		SELECT total,repeated,requests,covered,unresolved,COALESCE(device_key,''),COALESCE(source_status,''),COALESCE(n,0),COALESCE(users,0),COALESCE(sessions,0),first_at,last_at
		FROM coverage CROSS JOIN totals LEFT JOIN page ON true ORDER BY n DESC,last_at DESC,device_key`
	return sqlText, append(args, q.PageSize, int64(q.Page-1)*int64(q.PageSize))
}
