package admin

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

const incidentReportPath = "/api/admin/prompt-policy/incidents/report"
const reportCursorKey = "cyb_report_cursor_key"
const reportPermissionKey = "cyb_report_scope"

var reportSlots = make(chan struct{}, 2)

func incidentReportScope(c *gin.Context) string {
	if c.Request.Method != "GET" || c.FullPath() != incidentReportPath {
		return ""
	}
	got := c.GetHeader("X-CYB-Report-Key")
	if got == "" {
		return ""
	}
	for _, scope := range []string{"read", "evidence"} {
		env := "CYB_REPORT_READ_TOKEN"
		if scope == "evidence" {
			env = "CYB_REPORT_EVIDENCE_TOKEN"
		}
		if want := os.Getenv(env); len(want) >= 32 && subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1 {
			return scope
		}
	}
	return ""
}

type incidentReportCursor struct {
	Pos         database.IncidentReportPosition
	From, Until time.Time
}

func reportSigningKey(secret, scope, credential string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "cyb-report-cursor-key-v1\n%s\n%s", scope, credential)
	return mac.Sum(nil)
}
func cursorMAC(c *gin.Context, params url.Values, payload string) []byte {
	value, _ := c.Get(reportCursorKey)
	key, _ := value.([]byte)
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "cyb-report-v1\n%s\n%s\n%s", c.GetString(reportPermissionKey), params.Encode(), payload)
	return mac.Sum(nil)
}
func encodeReportCursor(c *gin.Context, p url.Values, v incidentReportCursor) string {
	b, _ := json.Marshal(v)
	body := base64.RawURLEncoding.EncodeToString(b)
	return body + "." + base64.RawURLEncoding.EncodeToString(cursorMAC(c, p, body))
}
func decodeReportCursor(c *gin.Context, p url.Values, raw string) (v incidentReportCursor, ok bool) {
	body, tag, ok := strings.Cut(raw, ".")
	if !ok || len(raw) > 3072 {
		return v, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(tag)
	if err != nil || !hmac.Equal(cursorMAC(c, p, body), sig) {
		return v, false
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || json.Unmarshal(b, &v) != nil || v.Pos.High <= 0 {
		return v, false
	}
	return v, true
}

func (h *Handler) GetIncidentReport(c *gin.Context) {
	p := c.Request.URL.Query()
	bad := func(msg string) { writeError(c, http.StatusBadRequest, msg) }
	q := database.IncidentReportQuery{Mode: p.Get("view"), Limit: 20, Filters: map[string]string{}}
	controls := map[string]bool{"window": true, "from": true, "until": true, "view": true, "group_by": true, "limit": true, "sample_per_group": true, "include_evidence": true, "cursor": true, "snapshot_id": true}
	for k, vs := range p {
		if len(vs) != 1 || len(vs[0]) > 320 && k != "cursor" {
			bad("invalid or repeated report parameter")
			return
		}
		if controls[k] {
			continue
		}
		if !database.IncidentReportFilterAllowed(k) {
			bad("unknown report filter: " + k)
			return
		}
		v := strings.TrimSpace(vs[0])
		switch k {
		case "min_score", "max_score", "account_group_id":
			if _, err := strconv.ParseInt(v, 10, 64); err != nil {
				bad("invalid numeric filter")
				return
			}
		case "api_key_id", "account_id", "status_code":
			if _, err := strconv.ParseInt(v, 10, 64); err != nil && v != "" {
				bad("invalid numeric filter")
				return
			}
		case "retry", "stream", "has_tools", "has_text", "truncated":
			if v != "" && v != "true" && v != "false" {
				bad("invalid boolean filter")
				return
			}
		}
		if k == "keyword" && v == "" {
			bad("empty keyword")
			return
		}
		q.Filters[k] = v
	}
	if e := p.Get("include_evidence"); e != "" {
		var err error
		q.IncludeEvidence, err = strconv.ParseBool(e)
		if err != nil {
			bad("invalid include_evidence")
			return
		}
	}
	if c.GetString(reportPermissionKey) == "read" && (q.IncludeEvidence || q.Filters["keyword"] != "") {
		writeError(c, http.StatusForbidden, "evidence permission required")
		return
	}
	if raw := p.Get("snapshot_id"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			bad("invalid snapshot_id")
			return
		}
		q.Snapshot = &n
	}
	if raw := p.Get("group_by"); raw != "" {
		q.GroupBy = strings.Split(raw, ",")
		if len(q.GroupBy) > 2 || (len(q.GroupBy) == 2 && q.GroupBy[0] == q.GroupBy[1]) {
			bad("choose one or two distinct group dimensions")
			return
		}
		for _, k := range q.GroupBy {
			if !database.IncidentReportGroupAllowed(k) {
				bad("unknown group dimension")
				return
			}
		}
	}
	if q.Mode == "" {
		q.Mode = "events"
		if len(q.GroupBy) > 0 {
			q.Mode = "groups"
		}
	}
	if q.Mode != "events" && q.Mode != "summary" && q.Mode != "groups" || (q.Mode == "groups") != (len(q.GroupBy) > 0) {
		bad("invalid report view")
		return
	}
	for _, v := range []struct {
		key      string
		target   *int
		min, max int
	}{{"limit", &q.Limit, 1, 100}, {"sample_per_group", &q.Samples, 0, 5}} {
		if raw := p.Get(v.key); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < v.min || n > v.max {
				bad("invalid " + v.key)
				return
			}
			*v.target = n
		}
	}
	if q.Samples*q.Limit > 100 || q.Samples > 0 && q.Mode != "groups" {
		bad("invalid sample budget")
		return
	}
	rawCursor := p.Get("cursor")
	p.Del("cursor")
	var pos *database.IncidentReportPosition
	span := 24 * time.Hour
	if w := p.Get("window"); w != "" {
		var err error
		span, err = time.ParseDuration(w)
		if err != nil || span <= 0 || span > 31*24*time.Hour || p.Get("from") != "" {
			bad("invalid report window")
			return
		}
	}
	if rawCursor != "" {
		v, ok := decodeReportCursor(c, p, rawCursor)
		if !ok {
			bad("invalid cursor for these filters")
			return
		}
		q.From, q.Until, pos = v.From, v.Until, &v.Pos
	} else {
		q.Until = time.Now().UTC()
		if raw := p.Get("until"); raw != "" {
			var err error
			q.Until, err = time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				bad("invalid until")
				return
			}
		}
		q.From = q.Until.Add(-span)
		if raw := p.Get("from"); raw != "" {
			var err error
			q.From, err = time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				bad("invalid from")
				return
			}
		}
	}
	if !q.From.Before(q.Until) || q.Until.Sub(q.From) > 31*24*time.Hour || q.Filters["keyword"] != "" && q.Until.Sub(q.From) > 24*time.Hour {
		bad("invalid range (keyword search supports up to 24h)")
		return
	}
	select {
	case reportSlots <- struct{}{}:
		defer func() { <-reportSlots }()
	default:
		c.Header("Retry-After", "2")
		writeError(c, http.StatusTooManyRequests, "report queries busy")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	page, err := h.db.IncidentReport(ctx, q, pos)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			writeError(c, http.StatusServiceUnavailable, "report timed out; narrow the time range")
			return
		}
		writeInternalError(c, err)
		return
	}
	next := ""
	if page.Next != nil {
		next = encodeReportCursor(c, p, incidentReportCursor{Pos: *page.Next, From: q.From, Until: q.Until})
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, struct {
		database.IncidentReportPage
		Version     int               `json:"version"`
		GeneratedAt time.Time         `json:"generated_at"`
		From        time.Time         `json:"from"`
		Until       time.Time         `json:"until"`
		Filters     map[string]string `json:"filters"`
		GroupBy     []string          `json:"group_by,omitempty"`
		Next        string            `json:"next_cursor,omitempty"`
	}{page, 1, time.Now().UTC(), q.From.UTC(), q.Until.UTC(), q.Filters, q.GroupBy, next})
}
