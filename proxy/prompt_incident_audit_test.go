package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestIncidentAuditUAFrameAndScanBudget(t *testing.T) {
	h := &Handler{}
	c := promptSessionLimitTestContext(testRootSessionA)
	c.Request.Header.Set("User-Agent", "Codex Desktop/1.23.4 (Windows 11)")
	c.Request.Header.Set("Originator", "desktop")
	attachUserAgentAudit(c)
	RecordUpstreamUserAgent(c.Request.Context(), "codex-cli/2.0")
	body := []byte(`{"input":[{"role":"user","content":"public test message"}]}`)
	c.Set(preservedInputSnapshotKey, body)
	captureUsageRequestIngress(c, body)
	i := database.PromptPolicyIncidentInput{Endpoint: "/v1/responses"}
	h.captureIncidentAudit(c, &i)
	require.Equal(t, "codex_desktop", i.Audit.UAFamily)
	require.Equal(t, "1.23.4", i.Audit.UAVersion)
	require.Equal(t, "Windows", i.Audit.OS)
	require.Equal(t, "rewritten", i.Audit.UAState)
	require.Equal(t, "desktop", i.Audit.Originator)
	require.Equal(t, "codex-cli/2.0", i.Audit.UpstreamUA)
	require.Contains(t, i.RequestEvidenceJSON, "public test message")
	c.Request.Header.Set("Upgrade", "websocket")
	c.Request.Header.Set("Connection", "upgrade")
	c.Set(preservedInputSnapshotKey, nil)
	c.Set("raw_body", body)
	h.captureIncidentAudit(c, &i)
	require.Equal(t, "ws_handshake", i.Audit.UASource)
	require.NotContains(t, i.RequestEvidenceJSON, "public test")
	c.Set(preservedInputSnapshotKey, []byte(strings.Repeat(" ", 257*1024)))
	h.captureIncidentAudit(c, &i)
	require.True(t, i.Audit.Truncated)
	require.Equal(t, "scan_budget", i.Audit.EvidenceKind)
	c.Request.Header.Add("User-Agent", "another")
	h.captureIncidentAudit(c, &i)
	require.Empty(t, i.Audit.ClientUA)
	require.Equal(t, "ambiguous", i.Audit.UASource)
}

func TestIncidentAuditRawRelayRetainsOnlyExplicitRefusal(t *testing.T) {
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "raw.db"))
	require.NoError(t, err)
	defer db.Close()
	h := &Handler{db: db}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	body := []byte(`{"input":"fixture text","client_metadata":{"installation_id":"45f4c254-6344-4555-9840-cddbdf171e62"}}`)
	captureUsageRequestIngress(c, body)
	for _, tc := range []struct {
		stream bool
		status int
		code   string
		want   bool
	}{{false, 400, "cyber_policy", true}, {true, 200, "cyber_policy", true}, {false, 400, "bio_policy", false}, {false, 400, "rate_limit_exceeded", false}, {false, 200, "", false}} {
		o := &rawRelayUsageObserver{stream: tc.stream}
		u := &database.UsageLogInput{Endpoint: "/v1/responses", Model: "fixture", StatusCode: tc.status, AttemptIndex: 1}
		d := &rawRelayDiagnostic{}
		if tc.stream {
			o.observeSSETerminal("response.failed", []byte(`{"type":"response.failed","response":{"status":"failed","error":{"code":"`+tc.code+`"}}}`))
			d.StreamOutcome = "failed"
		} else if tc.code != "" {
			o.observe([]byte(`{"error":{"message":"rejected","code":"` + tc.code + `"}}`))
		} else {
			o.observe([]byte(`{"output":"cyber_policy"}`))
		}
		h.auditRawRelayObservation(c, u, d, o, body)
		require.Equal(t, tc.want, u.PromptPolicyIncidentID != "")
		if tc.want {
			require.True(t, db.WaitPromptFilterAuditIdle(t.Context()))
			row, err := db.GetPromptPolicyIncident(t.Context(), u.PromptPolicyIncidentID)
			require.NoError(t, err)
			require.Zero(t, row.CandidateID)
			require.Equal(t, "raw_relay", row.Provider)
			require.Equal(t, "observed", row.DeviceStatus)
			var view promptfilter.IncidentInput
			require.NoError(t, json.Unmarshal([]byte(row.RequestEvidenceJSON), &view))
			require.True(t, view.PromptFromIncident)
		}
	}
}

func TestIncidentAuditLearningIsScopedToCurrentFrame(t *testing.T) {
	h := &Handler{}
	c := promptSessionLimitTestContext(testRootSessionA)
	c.Request.Header.Set("Connection", "upgrade")
	c.Request.Header.Set("Upgrade", "websocket")
	h.capturePromptRuleLearningEvidence(c, "/v1/responses", "frame-one", promptGuardEvaluation{})
	first, _ := h.promptRuleLearningEvidenceForUpstreamFailure(c, "/v1/responses", "frame-two")
	require.Equal(t, "frame-one", first.Model)
	resetPromptRequestSecurityFrame(c)
	second, available := h.promptRuleLearningEvidenceForUpstreamFailure(c, "/v1/responses", "frame-two")
	require.False(t, available)
	require.Equal(t, "frame-two", second.Model)
	require.Equal(t, database.PromptPolicyEvaluationUnavailable, second.EvaluationState)
}

func TestIncidentAuditRawRelayWireResponse(t *testing.T) {
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "wire.db"))
	require.NoError(t, err)
	defer db.Close()
	h := &Handler{db: db}
	for _, tc := range []struct {
		status      int
		media, wire string
		audit       bool
	}{
		{400, "application/json", `{"error":{"code":"cyber_policy","message":"fixture refusal"}}`, true},
		{200, "text/event-stream", "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"code\":\"cyber_policy\"}}}\n\n", true},
		{400, "application/json", `{"error":{"code":"invalid_input","message":"mentions cyber_policy"}}`, false},
	} {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		req := []byte(`{"input":"wire fixture"}`)
		captureUsageRequestIngress(c, req)
		response := &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {tc.media}}, Body: io.NopCloser(strings.NewReader(tc.wire))}
		u := &database.UsageLogInput{StatusCode: tc.status, Endpoint: "/v1/responses", AttemptIndex: 1}
		h.writeRawRelayResponse(c, response, req, u, &rawRelayDiagnostic{}, time.Now())
		require.Equal(t, tc.status, rec.Code)
		require.Equal(t, tc.wire, rec.Body.String())
		require.Equal(t, tc.audit, u.PromptPolicyIncidentID != "")
		if tc.audit {
			require.True(t, db.WaitPromptFilterAuditIdle(t.Context()))
			row, err := db.GetPromptPolicyIncident(t.Context(), u.PromptPolicyIncidentID)
			require.NoError(t, err)
			require.Zero(t, row.CandidateID)
			require.Equal(t, "wire fixture", row.PromptText)
		}
	}
}
