package proxy

import (
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestUsageTurnEffortKeepsOriginalAndCharge(t *testing.T) {
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "usage.db"))
	require.NoError(t, err)
	defer db.Close()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	const change = `{"type":"configuration_update","reasoning":{"effort":"disabled"}}`
	const root = `{"model":"gpt-6.3-astra","client_metadata":{"x-codex-turn-metadata":"{\"reasoning_effort\":\"persistent\"}"},"reasoning":{"effort":"high"},"input":[`
	captureUsageRequestIngress(c, []byte(root+change+`,{"type":"function_call_output","call_id":"a","output":{"type":"configuration_update","reasoning":{"effort":"low"}}}]}`))
	log := &database.UsageLogInput{AccountID: 123, ReasoningEffort: "high", StatusCode: 200, Model: "gpt-6.3-astra", Endpoint: "/v1/responses", InputTokens: 1000, OutputTokens: 100}
	before := database.UsageLogBilledCost(log)
	populateUsageRequestDiagnostics(c, log)
	require.Equal(t, "high", log.ReasoningEffort)
	require.Equal(t, "high", readUsageDiagnosticSnapshot(t, log).Request.ReasoningEffort)
	require.Equal(t, "persistent", log.TurnReasoningEffort)
	require.NoError(t, db.InsertUsageLog(t.Context(), log))
	db.FlushUsageLogs()
	logs, err := db.ListUsageLogsByTimeRange(t.Context(), time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.Len(t, logs, 1)
	require.Equal(t, "persistent", logs[0].ReasoningEffort)
	require.Positive(t, before)
	require.Equal(t, before, logs[0].AccountBilled)
	require.Equal(t, before, logs[0].UserBilled)
	resetCodexInternalRequestClassificationFrame(c)
	captureUsageRequestIngress(c, []byte(root+change+`,{"type":"configuration_update","reasoning":{"effort":"medium"}}]}`))
	populateUsageRequestDiagnostics(c, log)
	require.Equal(t, "medium", log.TurnReasoningEffort)
	resetCodexInternalRequestClassificationFrame(c)
	captureUsageRequestIngress(c, []byte(root+`{"role":"user","content":"disabled"}]}`))
	populateUsageRequestDiagnostics(c, log)
	require.Empty(t, log.TurnReasoningEffort)
}

func TestUsageTurnEffortDoesNotLeakAcrossFrames(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("GET", "/v1/responses", nil)
	c.Request.Header.Set("Connection", "Upgrade")
	c.Request.Header.Set("Upgrade", "websocket")
	log := &database.UsageLogInput{ReasoningEffort: "high", StatusCode: 200}
	for _, tc := range []struct {
		body, want string
		compact    bool
	}{
		{`{"type":"response.create","reasoning":{"effort":"high"},"previous_response_id":"resp_a","input":[],"client_metadata":{"x-codex-turn-metadata":{"reasoning_effort":"persistent"}}}`, "persistent", false},
		{`{"type":"response.create","reasoning":{"effort":"high"},"input":[{"type":"configuration_update","reasoning":{"effort":"disabled"}}],"client_metadata":{"x-codex-turn-metadata":{"reasoning_effort":"persistent"}}}`, "", true},
		{`{"type":"response.create","reasoning":{"effort":"high"},"input":[{"type":"configuration_update","reasoning":{"effort":"max"}}]}`, "max", false},
		{`{"type":"response.create","reasoning":{"effort":"high"},"input":[{"role":"user","content":"configuration_update persistent"}]}`, "", false},
		{`{"type":"response.create","reasoning":{"effort":"high"},"input":[{"type":"configuration_update","reasoning":{"effort":"disabled"}}]}`, "disabled", false},
		{`{"type":"response.create","generate":false}`, "", false},
	} {
		resetCodexInternalRequestClassificationFrame(c)
		log.Compact = tc.compact
		body := []byte(tc.body)
		release := beginRequestEnvelopeRead(c, body)
		captureUsageRequestIngress(c, body)
		release()
		populateUsageRequestDiagnostics(c, log)
		require.Equal(t, tc.want, log.TurnReasoningEffort, tc.body)
		require.Equal(t, "high", log.ReasoningEffort)
	}
}
