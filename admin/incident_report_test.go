package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestIncidentReportReadScopesAndCursor(t *testing.T) {
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "report.db"))
	require.NoError(t, err)
	defer db.Close()
	read, evidence := strings.Repeat("a", 32), strings.Repeat("b", 32)
	t.Setenv("CYB_REPORT_READ_TOKEN", read)
	t.Setenv("CYB_REPORT_EVIDENCE_TOKEN", evidence)
	h := &Handler{db: db, adminSecretEnv: "local-admin"}
	r := gin.New()
	g := r.Group("/api/admin", h.adminAuthMiddleware())
	g.GET("/prompt-policy/incidents/report", h.GetIncidentReport)
	g.GET("/prompt-policy/incidents/:id", func(c *gin.Context) { c.Status(200) })
	g.DELETE("/prompt-policy/incidents/report", func(c *gin.Context) { c.Status(200) })
	get := func(method, path, token string) (int, map[string]any) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("X-CYB-Report-Key", token)
		r.ServeHTTP(w, req)
		var v map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		return w.Code, v
	}
	for _, id := range []string{"one", "two", "three"} {
		i := database.PromptPolicyIncidentInput{IncidentID: id, RequestCorrelationID: id, UpstreamErrorCode: "cyber_policy", Model: "fixture", Audit: &database.IncidentAudit{UAFamily: "curl"}, RequestEvidenceJSON: `{"kind":"current_user","prompt_text":"sample-only"}`}
		require.True(t, db.EnqueueRawRelayIncident(i))
	}
	require.True(t, db.WaitPromptFilterAuditIdle(t.Context()))
	path := incidentReportPath + "?limit=1&model=fixture"
	status, v := get("GET", path, read)
	require.Equal(t, 200, status)
	require.NotContains(t, v["events"].([]any)[0], "excerpt")
	cursor := url.QueryEscape(v["next_cursor"].(string))
	status, v = get("GET", path+"&cursor="+cursor, read)
	require.Equal(t, 200, status)
	require.NotContains(t, v, "totals")
	for _, s := range []struct {
		path, token string
		status      int
	}{
		{path + "&cursor=" + cursor + "broken", read, 400}, {path + "&view=summary&cursor=" + cursor, read, 400}, {path + "&cursor=" + cursor, evidence, 400},
		{path + "&keyword=", read, 400}, {path + "&keyword=sample", read, 403}, {path + "&include_evidence=true", read, 403}, {path, "", 401}, {path + "&group_by=sql", read, 400},
		{path + "&window=2000h", read, 400}, {path + "&keyword=test&window=168h", evidence, 400}, {"/api/admin/prompt-policy/incidents/one", evidence, 401},
	} {
		got, _ := get("GET", s.path, s.token)
		require.Equal(t, s.status, got, s.path)
	}
	status, _ = get(http.MethodDelete, incidentReportPath, evidence)
	require.Equal(t, 401, status)
	status, v = get("GET", path+"&event_id=one&include_evidence=true", evidence)
	require.Equal(t, 200, status)
	row := v["events"].([]any)[0].(map[string]any)
	require.Len(t, row["decision"].(map[string]any)["attempts"], 1)
	require.Equal(t, "sample-only", row["request_evidence"].(map[string]any)["prompt_text"])
}
