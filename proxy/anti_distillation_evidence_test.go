package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/security/antidistill"
	"github.com/stretchr/testify/require"
)

// Exercise the normal Responses route, delivery accounting, and the NEXT turn's
// lookup. Only this in-process upstream stub runs; no inference is performed.
func TestEvidenceShadowThenEnforceThroughResponses(t *testing.T) {
	previous := AntiDistillationEvidenceMode()
	require.NoError(t, SetAntiDistillationEvidenceMode(evidenceShadow))
	t.Cleanup(func() { require.NoError(t, SetAntiDistillationEvidenceMode(previous)) })
	cfg := antidistill.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = antidistill.ModeBlock
	cfg.VirtualPipelineMode = antidistill.VirtualPipelineModeEnforce
	cfg.KeyAggregateEnabled = true
	cfg.BlockAction = antidistill.BlockActionError
	cfg.BlockThreshold = 75
	cfg.NearDuplicateEnabled = false
	antiDistillTestConfig(t, cfg)
	var sent atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sent.Add(1)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"resp_doc","object":"response","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"document reviewed"}]}],"usage":{"input_tokens":3200,"output_tokens":2400,"input_tokens_details":{"cached_tokens":0}}}`)
	}))
	defer up.Close()
	_, _, router := newModelQuotaTestHandler(t, 100, up.URL, false)
	sharedIntro := strings.Repeat("The archive catalogues contributions to the community garden and describes each season in the public record. ", 200)
	request := func(text string) *httptest.ResponseRecorder {
		b, err := json.Marshal(map[string]any{"model": "gpt-6-astra", "input": text, "stream": false})
		require.NoError(t, err)
		return antiDistillHTTP(router, "/v1/responses", "Go-http-client/1.1", b, "")
	}
	for i := range 27 {
		w := request(sharedIntro + fmt.Sprintf("Revision of archive page %d.", i))
		require.Equal(t, http.StatusOK, w.Code, "document %d", i)
		require.Contains(t, w.Body.String(), "document reviewed")
	}
	before := AntiDistillationStats()
	require.EqualValues(t, 27, sent.Load(), "shadow predictions must not send another request")
	require.EqualValues(t, 0, before.TotalBlocked)
	var predicted int64
	for _, cell := range before.EvidenceComparison.BySourceAndTransport {
		predicted += cell["repaired_only_blocked"]
	}
	require.Positive(t, predicted, "new independent-content evidence should mature without changing baseline deliveries")
	require.Positive(t, before.EvidenceComparison.CandidateLearningStages["ready_transitions"])
	require.NoError(t, SetAntiDistillationEvidenceMode(evidenceEnforce))
	require.Zero(t, AntiDistillationStats().TotalBlocked, "promotion must not present hypothetical blocks as previously served responses")
	w := request(sharedIntro + "A later revision in the same collection.")
	require.Equal(t, cfg.BlockStatusCode, w.Code)
	require.EqualValues(t, 27, sent.Load())
	require.EqualValues(t, 1, AntiDistillationStats().LearningStages["first_pipeline_block_turns"])
	first := AntiDistillationStats().RecentEvents[0]
	require.Equal(t, 75, first.Score)
	w = request(sharedIntro + "Another revision after enforcement.")
	require.Equal(t, cfg.BlockStatusCode, w.Code)
	require.EqualValues(t, 1, AntiDistillationStats().LearningStages["inherited_pipeline_block_turns"])
	inherited := AntiDistillationStats().RecentEvents[0]
	require.Equal(t, 75, inherited.Threshold)
	require.Equal(t, "inherited", inherited.ScoreExplanation.Source)
	require.Equal(t, 75, inherited.ScoreExplanation.InheritedScore)
	require.Zero(t, inherited.ScoreExplanation.ThresholdFloorAdjustment)
	require.Equal(t, first.GroupID, inherited.GroupID)
	require.NotEqual(t, first.CorrelationID, inherited.CorrelationID)
	cfg.BlockThreshold = 85
	UpdateAntiDistillationConfig(cfg)
	w = request(sharedIntro + "This revision follows a change to the global policy.")
	require.Equal(t, http.StatusOK, w.Code, "an old 75-point hold must not be promoted to 85")
	require.EqualValues(t, 28, sent.Load())
	require.EqualValues(t, 1, AntiDistillationStats().LearningStages["inherited_pipeline_block_turns"])
	w = request("Please review a separate, recent update to our local gardening calendar.")
	require.Equal(t, http.StatusOK, w.Code)
	require.EqualValues(t, 29, sent.Load())
	require.Nil(t, AntiDistillationStats().EvidenceComparison)
}

func TestEvidenceModesAndLogicalCorrelation(t *testing.T) {
	original := AntiDistillationEvidenceMode()
	t.Cleanup(func() { require.NoError(t, SetAntiDistillationEvidenceMode(original)) })
	cfg := antidistill.DefaultConfig()
	cfg.Enabled = true
	antiDistillTestConfig(t, cfg)
	require.NoError(t, SetAntiDistillationEvidenceMode(""))
	require.Equal(t, "shadow", AntiDistillationEvidenceMode())
	require.Error(t, SetAntiDistillationEvidenceMode("invalid"))
	in := antidistill.RequestInput{APIKeyID: 7, UserAgent: "ordinary client", PromptText: "test logical turn", MessageCount: 1, Endpoint: "/v1/responses"}
	a, first := pairedEvidence(in, true)
	b, second := pairedEvidence(in, true)
	require.NotEmpty(t, a.CorrelationID)
	require.NotEqual(t, a.CorrelationID, b.CorrelationID)
	require.NotEmpty(t, first.comparisonHandle.ActorKey)
	require.NotEmpty(t, second.comparisonHandle.ActorKey)
	out := antidistill.TurnOutcome{StatusCode: 200, Delivered: true, HasUsage: true, PromptTokens: 20}
	for _, turn := range []antiDistillTurn{first, second} {
		turn.engine.FinishTurn(turn.handle, out)
		repairedEvidenceEngine.FinishTurn(turn.comparisonHandle, out)
	}
	s := AntiDistillationStats()
	require.EqualValues(t, 2, s.LearningStages["metered_delivered_turns"])
	require.EqualValues(t, 2, s.EvidenceComparison.CandidateLearningStages["metered_delivered_turns"])
	require.EqualValues(t, 2, s.EvidenceComparison.BySourceAndTransport["shared/ws"]["compared"])
	require.NoError(t, SetAntiDistillationEvidenceMode("legacy"))
	_, only := pairedEvidence(in, false)
	require.Empty(t, only.comparisonHandle.ActorKey)
}
