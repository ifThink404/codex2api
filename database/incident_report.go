package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/security/promptfilter"
)

// Only expressions from this allowlist can reach SQL identifiers. All filter
// values are parameters. Missing dimensions have the stable group value "".
var incidentReportDimensions = map[string]string{
	"event_id": "i.incident_id", "request_id": "i.request_correlation_id", "model": "i.model", "endpoint": "i.endpoint", "protocol": "i.request_protocol", "transport": "i.transport",
	"status_code": "CAST(i.status_code AS TEXT)", "error_code": "i.upstream_error_code", "api_key_id": "CAST(i.api_key_id AS TEXT)", "key_name": "i.api_key_name",
	"account_id": "CAST(i.account_id AS TEXT)", "platform": "i.account_platform", "verified_platform": "CASE WHEN i.newapi_policy_status IN ('verified','signed_response') THEN i.newapi_platform END",
	"verified_user": "CASE WHEN i.newapi_policy_status IN ('verified','signed_response') THEN i.newapi_user_id END", "session": "i.session_hash",
	"device": "CASE WHEN " + promptGroupableDevice + " THEN i.device_key END", "device_source": "i.device_source", "device_status": "i.device_status", "fingerprint": "i.prompt_fingerprint",
	"ua_family": "a.ua_family", "ua_version": "a.ua_version", "os": "a.os", "ua_state": "a.ua_state", "request_type": "a.request_type", "agent": "a.registration",
	"route": "a.route", "proxy": "a.proxy_node", "region": "a.region", "gateway": "a.gateway", "evidence_kind": "a.evidence_kind",
	"local_state": "i.local_evaluation_state", "outcome": "i.local_outcome", "comparison": "i.local_comparison", "reason": "i.local_reason_code", "action": "i.local_action",
	"review": "CASE WHEN COALESCE(i.local_review_error,'')<>'' THEN 'error' WHEN i.local_review_flagged THEN 'flagged' WHEN COALESCE(i.local_review_model,'')<>'' THEN 'clear' END",
	"retry":  "CASE WHEN i.attempt_index>1 THEN 'true' ELSE 'false' END", "stream": "CASE WHEN i.transport IN ('sse','websocket','ws') THEN 'true' WHEN i.transport='http' THEN 'false' END",
	"has_tools": "CASE WHEN a.has_tools THEN 'true' WHEN NOT a.has_tools THEN 'false' END", "truncated": "CASE WHEN a.truncated THEN 'true' WHEN NOT a.truncated THEN 'false' END",
	"has_text": "CASE WHEN a.evidence_kind='current_user' OR ((a.evidence_kind='saved_excerpt' OR a.incident_id IS NULL) AND i.prompt_available) THEN 'true' WHEN a.incident_id IS NOT NULL THEN 'false' END",
}
var reportGroupDimensions = map[string]bool{"verified_platform": true, "verified_user": true, "device": true, "device_source": true, "device_status": true, "ua_family": true, "ua_version": true, "ua_state": true, "os": true, "model": true, "api_key_id": true, "account_id": true, "route": true, "proxy": true, "region": true, "gateway": true, "fingerprint": true, "request_type": true, "comparison": true, "evidence_kind": true, "agent": true, "protocol": true}

func IncidentReportFilterAllowed(key string) bool {
	_, ok := incidentReportDimensions[key]
	return ok || key == "account_group_id" || key == "rule" || key == "min_score" || key == "max_score" || key == "keyword"
}
func IncidentReportGroupAllowed(key string) bool { return reportGroupDimensions[key] }

type IncidentReportQuery struct {
	From, Until     time.Time
	Filters         map[string]string
	GroupBy         []string
	Mode            string
	Limit, Samples  int
	Snapshot        *int64
	IncludeEvidence bool
}
type IncidentReportPosition struct {
	High  int64     `json:"h"`
	Stamp string    `json:"t,omitempty"`
	ID    int64     `json:"i,omitempty"`
	Count int64     `json:"n,omitempty"`
	Keys  [2]string `json:"k,omitempty"`
}
type IncidentReportTotals struct {
	Events        int64 `json:"events"`
	Requests      int64 `json:"requests"`
	Devices       int64 `json:"devices"`
	RepeatDevices int64 `json:"repeat_devices"`
	WithUA        int64 `json:"requests_with_ua"`
	WithDevice    int64 `json:"requests_with_device"`
	WithText      int64 `json:"requests_with_text"`
}
type IncidentReportEvent struct {
	ID               int64 `json:"id"`
	sortStamp        string
	IncidentID       string                      `json:"incident_id"`
	Time             time.Time                   `json:"created_at"`
	Attempt          int                         `json:"attempt"`
	Fields           map[string]string           `json:"fields"`
	Excerpt          string                      `json:"excerpt,omitempty"`
	Evidence         *promptfilter.IncidentInput `json:"request_evidence,omitempty"`
	Audit            *IncidentAudit              `json:"audit,omitempty"`
	Decision         *IncidentReportDecision     `json:"decision,omitempty"`
	ExcerptOrigin    string                      `json:"excerpt_origin,omitempty"`
	ExcerptTruncated bool                        `json:"excerpt_truncated,omitempty"`
}
type IncidentReportDecision struct {
	UpstreamError     string            `json:"upstream_error,omitempty"`
	LocalScore        *int              `json:"local_score"`
	AuditScore        *int              `json:"local_audit_score"`
	Threshold         int               `json:"local_threshold"`
	ReviewModel       string            `json:"review_model,omitempty"`
	Rules             []string          `json:"rule_names,omitempty"`
	Attempts          []IncidentAttempt `json:"attempts,omitempty"`
	AttemptsTruncated bool              `json:"attempts_truncated,omitempty"`
}

type IncidentReportGroup struct {
	Values   []string              `json:"values"`
	Events   int64                 `json:"events"`
	Requests int64                 `json:"requests"`
	Users    int64                 `json:"verified_users"`
	Sessions int64                 `json:"sessions"`
	First    time.Time             `json:"first_seen"`
	Last     time.Time             `json:"last_seen"`
	Samples  []IncidentReportEvent `json:"samples,omitempty"`
}
type IncidentReportPage struct {
	Totals *IncidentReportTotals   `json:"totals,omitempty"`
	Events []IncidentReportEvent   `json:"events,omitempty"`
	Groups []IncidentReportGroup   `json:"groups,omitempty"`
	Next   *IncidentReportPosition `json:"-"`
	High   int64                   `json:"snapshot_id"`
}

const reportRequestKey = `CAST(COALESCE(i.api_key_id,0) AS TEXT)||'/'||CASE WHEN COALESCE(i.request_correlation_id,'')='' THEN 'e/'||i.incident_id ELSE 'r/'||i.request_correlation_id END`
const reportUserKey = `CASE WHEN i.newapi_policy_status IN ('verified','signed_response') AND i.newapi_platform<>'' AND i.newapi_user_id<>'' THEN CAST(LENGTH(i.newapi_platform) AS TEXT)||'/'||i.newapi_platform||i.newapi_user_id END`
const reportTables = ` FROM prompt_policy_incidents i LEFT JOIN prompt_incident_audit a ON a.incident_id=i.incident_id`

func reportParam(args *[]any, v any) string {
	*args = append(*args, v)
	return "$" + strconv.Itoa(len(*args))
}
func reportDimension(key string) string { return "COALESCE(" + incidentReportDimensions[key] + ",'')" }
func reportLike(s string) string {
	return "%" + strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(strings.ToLower(s)) + "%"
}
func (db *DB) reportWhere(q IncidentReportQuery, high int64) (string, []any, error) {
	args := []any{q.From.UTC(), q.Until.UTC(), high}
	where := " WHERE i.upstream_error_code='cyber_policy' AND i.created_at >= $1 AND i.created_at < $2 AND i.id <= $3"
	keys := make([]string, 0, len(q.Filters))
	for k := range q.Filters {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := q.Filters[k]
		if !IncidentReportFilterAllowed(k) {
			return "", nil, fmt.Errorf("unknown filter %s", k)
		}
		var clause string
		switch k {
		case "min_score", "max_score", "account_group_id":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return "", nil, err
			}
			p := reportParam(&args, n)
			switch k {
			case "min_score":
				clause = "i.local_score >= " + p
			case "max_score":
				clause = "i.local_score <= " + p
			default:
				if db.isSQLite() {
					clause = "EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(i.account_group_ids) THEN i.account_group_ids ELSE '[]' END) g WHERE g.value=" + p + ")"
				} else {
					clause = "CAST(i.account_group_ids AS jsonb) @> jsonb_build_array(CAST(" + p + " AS bigint))"
				}
			}
		case "rule":
			p := reportParam(&args, v)
			if db.isSQLite() {
				clause = "EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(i.local_matched_patterns) THEN i.local_matched_patterns ELSE '[]' END) m WHERE (CASE WHEN m.type='object' THEN json_extract(m.value,'$.name') END)=" + p + ")"
			} else {
				clause = "CAST(CASE WHEN i.local_matched_patterns IS JSON ARRAY THEN i.local_matched_patterns ELSE '[]' END AS jsonb) @> jsonb_build_array(jsonb_build_object('name',CAST(" + p + " AS TEXT)))"
			}
		case "keyword":
			p := reportParam(&args, reportLike(v))
			clause = "(LOWER(i.prompt_text) LIKE " + p + " ESCAPE '!' OR LOWER(i.upstream_error) LIKE " + p + " ESCAPE '!' OR LOWER(a.evidence) LIKE " + p + " ESCAPE '!')"
		default:
			clause = reportDimension(k) + "=" + reportParam(&args, v)
		}
		where += " AND " + clause
	}
	return where, args, nil
}

func (db *DB) IncidentReport(ctx context.Context, q IncidentReportQuery, pos *IncidentReportPosition) (out IncidentReportPage, err error) {
	if q.Limit < 1 || q.Limit > 100 || q.Samples < 0 || q.Samples > 5 || q.From.IsZero() || !q.From.Before(q.Until) || q.Until.Sub(q.From) > 31*24*time.Hour || len(q.GroupBy) > 2 {
		return out, fmt.Errorf("invalid report bounds")
	}
	for _, k := range q.GroupBy {
		if !IncidentReportGroupAllowed(k) {
			return out, fmt.Errorf("invalid group dimension")
		}
	}
	if q.Mode != "events" && q.Mode != "summary" && (q.Mode != "groups" || len(q.GroupBy) == 0) {
		return out, fmt.Errorf("invalid report mode")
	}
	// A repeatable snapshot for the first page covers totals, rows and samples.
	tx, err := db.conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if pos == nil {
		err = tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(id),0) FROM prompt_policy_incidents").Scan(&out.High)
	} else {
		out.High = pos.High
	}
	if err != nil {
		return out, err
	}
	if q.Snapshot != nil && *q.Snapshot < out.High {
		out.High = *q.Snapshot
	}
	where, args, err := db.reportWhere(q, out.High)
	if err != nil {
		return out, err
	}
	if pos == nil {
		out.Totals = &IncidentReportTotals{}
		v := out.Totals
		err = tx.QueryRowContext(ctx, `WITH selected AS MATERIALIZED (SELECT `+reportRequestKey+` AS rk,`+reportDimension("device")+` AS dk,`+reportDimension("ua_family")+` AS ua,`+reportDimension("has_text")+` AS txt`+reportTables+where+`), devices AS (SELECT dk,COUNT(DISTINCT rk) AS n FROM selected WHERE dk<>'' GROUP BY dk)
		SELECT COUNT(*),COUNT(DISTINCT rk),(SELECT COUNT(*) FROM devices),(SELECT COUNT(*) FROM devices WHERE n>1),COUNT(DISTINCT CASE WHEN ua<>'' THEN rk END),COUNT(DISTINCT CASE WHEN dk<>'' THEN rk END),COUNT(DISTINCT CASE WHEN txt='true' THEN rk END) FROM selected`, args...).Scan(&v.Events, &v.Requests, &v.Devices, &v.RepeatDevices, &v.WithUA, &v.WithDevice, &v.WithText)
		if err != nil {
			return out, err
		}
	}
	switch q.Mode {
	case "events":
		if pos != nil {
			where += " AND (i.created_at,i.id) < (" + reportParam(&args, pos.Stamp) + "," + reportParam(&args, pos.ID) + ")"
		}
		out.Events, err = reportEvents(ctx, tx, where, args, q.Limit+1)
		if err == nil && len(out.Events) > q.Limit {
			out.Events = out.Events[:q.Limit]
			out.Next = &IncidentReportPosition{High: out.High, ID: out.Events[q.Limit-1].ID, Stamp: out.Events[q.Limit-1].sortStamp}
		}
	case "groups":
		err = reportGroups(ctx, tx, q, pos, where, args, &out)
	}
	if err != nil {
		return out, err
	}
	if q.IncludeEvidence {
		if err = reportExcerpts(ctx, tx, &out, q.Mode == "events" && q.Filters["event_id"] != ""); err != nil {
			return out, err
		}
	}
	if q.IncludeEvidence && q.Mode == "events" && q.Filters["event_id"] != "" && len(out.Events) == 1 {
		if err = reportDecision(ctx, tx, &out.Events[0]); err != nil {
			return out, err
		}
	}
	return out, tx.Commit()
}

func reportDecision(ctx context.Context, tx *sql.Tx, event *IncidentReportEvent) error {
	var d IncidentReportDecision
	var patterns string
	var i PromptPolicyIncident
	i.IncidentID = event.IncidentID
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(api_key_id,0),COALESCE(request_correlation_id,''),SUBSTR(COALESCE(upstream_error,''),1,8192),
        local_score,local_audit_score,COALESCE(local_threshold,0),COALESCE(local_review_model,''),COALESCE(local_matched_patterns,'[]')
        FROM prompt_policy_incidents WHERE incident_id=$1`, i.IncidentID).Scan(&i.APIKeyID, &i.RequestCorrelationID, &d.UpstreamError, &d.LocalScore, &d.AuditScore, &d.Threshold, &d.ReviewModel, &patterns)
	if err != nil {
		return err
	}
	d.UpstreamError, _ = promptfilter.IncidentExcerpt(d.UpstreamError, 4096)
	d.ReviewModel, _ = promptfilter.IncidentExcerpt(d.ReviewModel, 128)
	var matches []struct {
		Name string `json:"name"`
	}
	if json.Unmarshal([]byte(patterns), &matches) == nil {
		for _, m := range matches {
			name, _ := promptfilter.IncidentExcerpt(m.Name, 128)
			if name != "" {
				d.Rules = append(d.Rules, name)
			}
			if len(d.Rules) >= 32 {
				break
			}
		}
	}
	d.Attempts, d.AttemptsTruncated, err = incidentAttempts(ctx, tx, &i)
	event.Decision = &d
	return err
}

var reportEventColumns = []string{"request_id", "model", "endpoint", "protocol", "transport", "status_code", "error_code", "api_key_id", "key_name", "account_id", "device", "device_status", "device_source", "ua_family", "ua_version", "os", "ua_state", "request_type", "agent", "route", "proxy", "region", "gateway", "evidence_kind", "fingerprint", "local_state", "outcome", "comparison", "review", "truncated", "has_tools", "session", "platform", "verified_platform", "verified_user", "action", "reason", "retry", "has_text"}

func reportEvents(ctx context.Context, tx *sql.Tx, where string, args []any, limit int) ([]IncidentReportEvent, error) {
	selects := make([]string, len(reportEventColumns))
	for n, key := range reportEventColumns {
		selects[n] = reportDimension(key)
	}
	rows, err := tx.QueryContext(ctx, "SELECT i.id,i.incident_id,i.created_at,CAST(i.created_at AS TEXT),COALESCE(i.attempt_index,0),"+strings.Join(selects, ",")+reportTables+where+" ORDER BY i.created_at DESC,i.id DESC LIMIT "+reportParam(&args, limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []IncidentReportEvent
	for rows.Next() {
		var e IncidentReportEvent
		var at any
		values := make([]string, len(selects))
		dest := []any{&e.ID, &e.IncidentID, &at, &e.sortStamp, &e.Attempt}
		for n := range values {
			dest = append(dest, &values[n])
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		if e.Time, err = parseDBTimeValue(at); err != nil {
			return nil, err
		}
		e.Fields = make(map[string]string)
		for n, v := range values {
			if v != "" {
				e.Fields[reportEventColumns[n]] = v
			}
		}
		events = append(events, e)
	}
	return events, rows.Err()
}

func reportGroups(ctx context.Context, tx *sql.Tx, q IncidentReportQuery, pos *IncidentReportPosition, where string, args []any, out *IncidentReportPage) error {
	d1, d2 := reportDimension(q.GroupBy[0]), "''"
	if len(q.GroupBy) > 1 {
		d2 = reportDimension(q.GroupBy[1])
	}
	pageArgs := append([]any(nil), args...)
	stmt := `WITH grouped AS (SELECT ` + d1 + ` AS k1,` + d2 + ` AS k2,COUNT(*) AS events, COUNT(DISTINCT ` + reportRequestKey + `) AS n,
	COUNT(DISTINCT ` + reportUserKey + `) AS users,COUNT(DISTINCT NULLIF(i.session_hash,'')) AS sessions, MIN(i.created_at) AS first_at, MAX(i.created_at) AS last_at` + reportTables + where + ` GROUP BY 1,2)
	SELECT k1,k2,events,n,users,sessions,first_at,last_at FROM grouped`
	if pos != nil {
		n := reportParam(&pageArgs, pos.Count)
		k1 := reportParam(&pageArgs, pos.Keys[0])
		k2 := reportParam(&pageArgs, pos.Keys[1])
		stmt += " WHERE n<" + n + " OR (n=" + n + " AND (k1>" + k1 + " OR (k1=" + k1 + " AND k2>" + k2 + ")))"
	}
	stmt += " ORDER BY n DESC,k1,k2 LIMIT " + reportParam(&pageArgs, q.Limit+1)
	rows, err := tx.QueryContext(ctx, stmt, pageArgs...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var g IncidentReportGroup
		var k1, k2 string
		var first, last any
		if err := rows.Scan(&k1, &k2, &g.Events, &g.Requests, &g.Users, &g.Sessions, &first, &last); err != nil {
			return err
		}
		g.Values = []string{k1}
		if len(q.GroupBy) > 1 {
			g.Values = append(g.Values, k2)
		}
		if g.First, err = parseDBTimeValue(first); err != nil {
			return err
		}
		if g.Last, err = parseDBTimeValue(last); err != nil {
			return err
		}
		out.Groups = append(out.Groups, g)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(out.Groups) > q.Limit {
		out.Groups = out.Groups[:q.Limit]
		last := out.Groups[q.Limit-1]
		p := IncidentReportPosition{High: out.High, Count: last.Requests}
		copy(p.Keys[:], last.Values)
		out.Next = &p
	}
	if q.Samples == 0 || len(out.Groups) == 0 {
		return nil
	}
	slots := map[[2]string]int{}
	var selected []string
	for i, g := range out.Groups {
		var k [2]string
		copy(k[:], g.Values)
		slots[k] = i
		selected = append(selected, "("+d1+"="+reportParam(&args, k[0])+" AND "+d2+"="+reportParam(&args, k[1])+")")
	}
	// Pick one row per logical request, then one representative per non-empty
	// fingerprint. No candidate-wide evidence can cross group boundaries.
	stmt = `WITH matching AS (SELECT ` + d1 + ` AS k1,` + d2 + ` AS k2,i.id,i.incident_id,i.created_at,i.attempt_index,` + reportRequestKey + ` AS rk, COALESCE(i.prompt_fingerprint,'') AS fp,i.model` + reportTables + where + ` AND (` + strings.Join(selected, " OR ") + `)),
	requests AS (SELECT *, row_number() OVER(PARTITION BY k1,k2,rk ORDER BY id DESC) AS r FROM matching),
	prints AS (SELECT *,row_number() OVER(PARTITION BY k1,k2, CASE WHEN fp='' THEN 'r/'||rk ELSE 'f/'||fp END ORDER BY id DESC) AS f FROM requests WHERE r=1),
	samples AS (SELECT *,row_number() OVER(PARTITION BY k1,k2 ORDER BY id DESC) AS s FROM prints WHERE f=1)
	SELECT k1,k2,id,incident_id,created_at,attempt_index,fp,model FROM samples WHERE s<=` + reportParam(&args, q.Samples) + ` ORDER BY k1,k2,s`
	samples, err := tx.QueryContext(ctx, stmt, args...)
	if err != nil {
		return err
	}
	defer samples.Close()
	for samples.Next() {
		var k [2]string
		var e IncidentReportEvent
		var at any
		var fp, model string
		if err := samples.Scan(&k[0], &k[1], &e.ID, &e.IncidentID, &at, &e.Attempt, &fp, &model); err != nil {
			return err
		}
		if e.Time, err = parseDBTimeValue(at); err != nil {
			return err
		}
		e.Fields = map[string]string{"model": model, "fingerprint": fp}
		g := &out.Groups[slots[k]]
		g.Samples = append(g.Samples, e)
	}
	return samples.Err()
}

func reportExcerpts(ctx context.Context, tx *sql.Tx, out *IncidentReportPage, detail bool) error {
	items := map[string]*IncidentReportEvent{}
	for i := range out.Events {
		e := &out.Events[i]
		items[e.IncidentID] = e
	}
	for i := range out.Groups {
		for j := range out.Groups[i].Samples {
			e := &out.Groups[i].Samples[j]
			items[e.IncidentID] = e
		}
	}
	if len(items) == 0 {
		return nil
	}
	var args []any
	var params []string
	for id := range items {
		params = append(params, reportParam(&args, id))
	}
	projection := "SUBSTR(COALESCE(NULLIF(i.prompt_text,''),i.prompt_preview,''),1,1600),COALESCE(a.evidence,''),''"
	if detail {
		projection = "SUBSTR(COALESCE(NULLIF(i.prompt_text,''),i.prompt_preview,''),1,12288),COALESCE(a.evidence,''),COALESCE(a.detail,'')"
	}
	rows, err := tx.QueryContext(ctx, "SELECT i.incident_id,"+projection+reportTables+" WHERE i.incident_id IN ("+strings.Join(params, ",")+")", args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, prompt, raw, meta string
		if err := rows.Scan(&id, &prompt, &raw, &meta); err != nil {
			return err
		}
		var evidence promptfilter.IncidentInput
		valid := raw != "" && json.Unmarshal([]byte(raw), &evidence) == nil
		if detail {
			if !valid || evidence.PromptFromIncident {
				var cut bool
				evidence.PromptText, cut = promptfilter.IncidentExcerpt(prompt, 12*1024)
				evidence.Truncated = evidence.Truncated || cut
				evidence.PromptFromIncident = false
				if !valid {
					evidence.Kind = "not_recorded"
					if evidence.PromptText != "" {
						evidence.Kind = "saved_excerpt"
					}
				}
			}
			items[id].Evidence = &evidence
			if meta != "" {
				if err := json.Unmarshal([]byte(meta), &items[id].Audit); err != nil {
					return err
				}
			}
		}
		if valid && !evidence.PromptFromIncident {
			prompt = evidence.PromptText
			if prompt == "" && evidence.RecentUser != "" {
				prompt = evidence.RecentUser
				items[id].ExcerptOrigin = "history"
			}
			if prompt == "" && len(evidence.Context) > 0 {
				prompt = evidence.Context[0].Text
				items[id].ExcerptOrigin = string(evidence.Context[0].Origin)
			}
		}
		if items[id].ExcerptOrigin == "" {
			items[id].ExcerptOrigin = evidence.Kind
			if evidence.Kind == "" {
				items[id].ExcerptOrigin = "saved_excerpt"
			}
		}
		items[id].Excerpt, items[id].ExcerptTruncated = promptfilter.IncidentExcerpt(prompt, 1024)
		items[id].ExcerptTruncated = items[id].ExcerptTruncated || evidence.Truncated
	}
	return rows.Err()
}
