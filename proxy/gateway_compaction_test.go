package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestGatewayCompactionIngressAndAccountChange(t *testing.T) {
	h, _, a, mock := siwcTestHandler(t)
	a.SIWCTransport = "http"
	state, err := h.db.SealGatewayCompactionSummary(responseCacheOwner(7), "recovery BLUE-ORCHID-47")
	require.NoError(t, err)
	for _, endpoint := range []string{"/v1/responses", "/v1/responses/compact"} {
		body := fmt.Sprintf(`{"model":"gpt-6-astra","input":[{"type":"compaction","encrypted_content":%q},{"type":"function_call_output","call_id":"c","output":{"type":"compaction","encrypted_content":"c2c:v1:nested-business-data","amount":9007199254740993123}},{"role":"user","content":"continue"}]}`, state)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
		if strings.HasSuffix(endpoint, "/compact") {
			mock.output = json.RawMessage(siwcTestCompactOutput)
			h.ResponsesCompact(c)
		} else {
			h.Responses(c)
		}
		require.Equal(t, 200, w.Code, w.Body.String())
		seen := mock.snapshot()
		sent := string(seen[len(seen)-1].Body)
		require.Equal(t, "recovery BLUE-ORCHID-47", gjson.Get(sent, "input.0.content.0.text").String())
		require.NotContains(t, sent, state)
		require.Contains(t, sent, "9007199254740993123")
		require.Contains(t, sent, "c2c:v1:nested-business-data")
	}
	// Invalid, unknown-version and foreign-owner checkpoints never reach upstream.
	before := len(mock.snapshot())
	for _, key := range []int64{7, 8} {
		bad := state
		if key == 7 {
			bad = "c2c:v2:unknown"
		}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set(contextAPIKeyID, key)
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: key})
		c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(fmt.Sprintf(`{"model":"gpt-6-astra","input":[{"type":"compaction","encrypted_content":%q}]}`, bad)))
		h.Responses(c)
		require.Equal(t, 400, w.Code, w.Body.String())
		require.Equal(t, "invalid_compaction_state", gjson.GetBytes(w.Body.Bytes(), "error.code").String())
	}
	require.Len(t, mock.snapshot(), before)
}

func TestGatewayCompactionCachedSummarySurvivesCredentialChange(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	cred, _, err := e.credentials(t.Context(), a, "")
	require.NoError(t, err)
	summary, _ := json.Marshal(responsesCompactionDeveloperMessage("final-summary"))
	id, _, err := siwcCacheCompleted(t.Context(), t.Name(), a.ID(), cred.OwnerID(), []json.RawMessage{summary}, siwcHistoryTestEvent("legacy"), nil)
	require.NoError(t, err)
	a.DBID++
	m.mu.Lock()
	m.output = nil
	m.mu.Unlock()
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(id, "continue"))
	require.Contains(t, string(m.snapshot()[0].Body), "final-summary")
}

func TestGatewayCompactionRetainsImagesAndDisablesGenerationControls(t *testing.T) {
	input := []byte(`{"model":"gpt-6.1-sol","instructions":"Preserve exact IDs.","reasoning":{"effort":"xhigh"},"context_management":[{"type":"compaction","compact_threshold":1000}],"input":[{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,cGljdHVyZQ=="},{"type":"input_text","text":"label 47"}]},{"type":"configuration_update","reasoning":{"effort":"xhigh"}},{"type":"compaction_trigger"}]}`)
	out, _, err := prepareSIWCRequest(input, false)
	require.NoError(t, err)
	require.Contains(t, string(out), "data:image/png;base64,cGljdHVyZQ==")
	require.Contains(t, string(out), "Preserve exact IDs.")
	require.Equal(t, "low", gjson.GetBytes(out, "reasoning.effort").String())
	require.Equal(t, "none", gjson.GetBytes(out, "tool_choice").String())
	require.EqualValues(t, 1000, gjson.GetBytes(out, "context_management.0.compact_threshold").Int())
}

func BenchmarkGatewayCompactionOrdinaryIngress(b *testing.B) {
	h := &Handler{}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	cacheRequestCompactionMeta(c, requestCompactionMeta{})
	body := []byte(`{"input":"` + strings.Repeat("x", 8<<20) + `"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := h.restoreGatewayCompaction(c, body)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func TestGatewayCompactionVerifiedUserRestoresBeforeRouting(t *testing.T) {
	const secret = "compaction-signed-test-secret"
	h := newPromptFilterBindingTestHandler(t, promptGuardTestConfig(), []database.PromptFilterNewAPIBinding{{APIKeyID: 101, PlatformCode: "gateway-a", Secret: secret, Enabled: true}})
	h.db = siwcCompactionTestCodec(t)
	request := func(user string, body []byte) *gin.Context {
		c := signedBoundNewAPIPolicyContext(t, "request-"+user+NewUpstreamSessionUUID(), newAPIIdentity{UserID: user, ClientIP: "203.0.113.1"}, body, 101, "gateway-a", secret, promptSessionTestFingerprint("session"))
		addSignedNewAPIPolicyMetaWithSecret(t, c, newAPIPolicyMeta{PlatformID: "gateway-a", TokenID: 8, ChannelID: 1, Profile: promptfilter.GuardProfileBalanced, Mode: promptfilter.GuardModeEnforce, Provider: string(promptfilter.ModelFamilyOpenAI), Protocol: string(promptfilter.ProtocolResponses), SessionFingerprint: promptSessionTestFingerprint("session")}, true, secret)
		cacheRequestCompactionMeta(c, requestBodyCompactionMeta(body))
		return c
	}
	c := request("42", []byte(`{"input":"hello"}`))
	policy, ok := h.verifyNewAPIPolicyContext(c, h.promptFilterConfigForRequest(c).Advanced.NewAPI, []byte(`{"input":"hello"}`))
	require.True(t, ok)
	bindTransportOwner(c, policy, ok)
	state, err := h.db.SealGatewayCompactionSummary(responseCacheOwnerForRequest(c, 101), "signed owner summary")
	require.NoError(t, err)
	body := []byte(fmt.Sprintf(`{"input":[{"type":"compaction","encrypted_content":%q}]}`, state))
	fresh := request("42", body)
	require.Empty(t, verifiedTransportUser(fresh.Request.Context()))
	out, apiErr := h.restoreGatewayCompaction(fresh, body)
	require.Nil(t, apiErr)
	require.Contains(t, string(out), "signed owner summary")
	_, apiErr = h.restoreGatewayCompaction(request("43", body), body)
	require.NotNil(t, apiErr, "same API key must not cross a verified user boundary")
}
