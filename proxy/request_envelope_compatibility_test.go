package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestLargeSessionSeedMatchesEstablishedRouting(t *testing.T) {
	text := strings.Repeat(" opening\t\"text\" <&> \\\n\u2028", 2200)
	encoded, err := json.Marshal(text)
	require.NoError(t, err)
	content := `[{"type":"input_text","text":` + string(encoded) + `,"n":1e+20,"k":"\ud800","k":"\u003c"}]`
	for _, source := range []string{
		`{"instructions":"p","input":[{"role":"developer","content":` + content + `},{"role":"user","content":` + content + `}]}`,
		`{"messages":[{"role":"assistant"},{"role":"user","content":` + content + `}]}`,
		`{"input":` + string(encoded) + `}`,
		`{"input":[{"role":"user","content":` + content + `}],"previous_response_id":"existing"}`,
	} {
		var pretty bytes.Buffer
		require.NoError(t, json.Indent(&pretty, []byte(source), "", "  "))
		for _, body := range [][]byte{[]byte(source), pretty.Bytes()} {
			c := transportTestContext()
			finish := beginResponsesIngressRead(c, body)
			scope := requestEnvelopeScope(c, body)
			require.NotNil(t, scope)
			want := referenceContentSessionSeed(body)
			require.Equal(t, want, deriveContentSessionSeedWithScope(body, scope))
			replacement := bytes.ReplaceAll(body, []byte("opening"), []byte("changed"))
			require.Equal(t, referenceContentSessionSeed(replacement), deriveContentSessionSeedWithScope(replacement, scope))
			finish()
		}
	}
}

func TestResponsesIngressSharesOnlyTheCurrentFrame(t *testing.T) {
	c := transportTestContext()
	makeFrame := func(model string) []byte {
		return []byte(`{"input":"` + strings.Repeat("x", 40<<10) + `","model":"` + model + `","service_tier":"priority","access_programs":null}`)
	}
	first := makeFrame("first")
	second := makeFrame("other")
	closeFirst := beginResponsesIngressRead(c, first)
	var group, route responseRoutingControls
	firstProjection := group.read(c, first)
	leaveNested := beginRequestEnvelopeRead(c, first)
	require.True(t, sameSIWCForwardBuffer(firstProjection, route.read(c, first)))
	leaveNested()
	require.NotNil(t, requestEnvelopeScope(c, first))
	require.Nil(t, requestEnvelopeScope(c, second))
	require.Equal(t, "other", requestEnvelopeField(c, second, "model").String())
	require.Equal(t, "other", gjson.GetBytes(route.read(c, second), "model").String())
	captureUsageRequestIngress(c, first)
	state := usageRequestDiagnosticState(c)
	oldAccess, oldTier := state.AccessPrograms.Inbound, state.ClientServiceTier
	require.Equal(t, captureAccessPrograms(first), oldAccess)
	require.Equal(t, captureClientServiceTier(first), oldTier)
	closeFirst()
	closeSecond := beginResponsesIngressRead(c, second)
	defer closeSecond()
	closeFirst()
	require.Nil(t, requestEnvelopeScope(c, first))
	require.NotNil(t, requestEnvelopeScope(c, second))
	clear(first)
	require.Equal(t, "null", string(oldAccess.Value))
	require.Equal(t, "priority", *oldTier.Value)
}

func TestResponsesIngressOriginalValidationResults(t *testing.T) {
	pad := `{"padding":"` + strings.Repeat("x", 40<<10) + `",`
	deep := strings.Repeat(`{"client_metadata":`, 33) + "{}" + strings.Repeat("}", 33)
	badMetadata := `{"turn_id":"a","turn_id":"b"}`
	for _, rest := range []string{
		`"m\u006fdel":"valid","input":[{"role":"user","content":"client_metadata"}],"reasoning":{"effort":"low"}}`,
		`"model":null,"input":[]}`, `"model":12,"reasoning":{"effort":null}}`,
		`"input":[{"type":"unsupported"}],"client_metadata":"{\"turn_id\":\"a\",\"turn_id\":\"b\"}"}`,
		`"model":"first","m\u006fdel":null,"client_metadata":{},"client_metad\u0061ta":{}}`,
		`"client_metadata":` + deep + `,"X-Codex-Turn-Metadata":` + badMetadata + `}`,
		`"Client-Metadata":` + badMetadata + `,"X-Codex-Turn-Metadata":` + deep + `}`,
		`"model":"broken","input":[}`,
	} {
		c := transportTestContext()
		body := []byte(pad + rest)
		finish := beginResponsesIngressRead(c, body)
		expected := validateCodexMetadataDuplicates(body, false, 0)
		got := validateIngressMetadataDuplicates(c, body)
		if expected != nil {
			require.EqualError(t, got, expected.Error())
		} else {
			require.NoError(t, got)
		}
		rules := api.ResponsesAPIValidationRulesForModel("valid")
		rules["reasoning.effort"] = []api.ValidationRule{api.Required(), api.TypeString()}
		want := api.NewValidator(body).ValidateRequest(rules)
		actual := validateResponsesIngressFields(c, api.NewValidator(body), rules)
		require.Equal(t, want.Valid, actual.Valid)
		require.ElementsMatch(t, want.Errors, actual.Errors)
		finish()
		require.Nil(t, requestEnvelopeScope(c, body))
	}
}

func TestResponsesIngressLargeHistoryRoundTrip(t *testing.T) {
	var path, authorization string
	var outgoing []byte
	upstream := newOpenAIResponsesSSEUpstream(&path, &authorization, &outgoing)
	defer upstream.Close()
	store := newOpenAIResponsesRelayStore(upstream.URL)
	defer store.Stop()
	h := NewHandler(store, nil, nil, nil)
	content := strings.Repeat("literal client_metadata and previous_response_id ", 1200)
	body := []byte(`{"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"` + content + `"}]}],"model":"gpt-4.1-direct","stream":true}`)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	h.Responses(c)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"type":"response.completed"`)
	require.Equal(t, "/v1/responses", path)
	require.Equal(t, content, gjson.GetBytes(outgoing, "input.0.content.0.text").String())
	_, bound := c.Get(requestEnvelopeScopeKey)
	require.False(t, bound)
}

// Frozen pre-projection behavior, including gjson's duplicate-key rules.
func referenceRequestCompactionMeta(body []byte) requestCompactionMeta {
	meta := requestCompactionMeta{}
	inspect := func(item gjson.Result) {
		switch {
		case gjsonResultIsCompactionTrigger(item):
			meta.ProtocolTriggered = true
		case gjsonResultIsCompactionHistory(item):
			meta.HasHistory = true
		}
	}
	if referenceResponsesInputMayHaveType(body, "compaction_trigger", "compaction", "context_compaction") {
		input := gjson.GetBytes(body, "input")
		if input.IsArray() {
			input.ForEach(func(_, item gjson.Result) bool { inspect(item); return true })
		} else {
			inspect(input)
		}
	}
	meta.UsageTriggered = meta.ProtocolTriggered
	client := gjson.GetBytes(body, "client_metadata")
	if client.IsObject() {
		turn := client.Get("x-codex-turn-metadata")
		if turn.Type == gjson.String && turnMetadataIndicatesCompaction(turn.String()) {
			meta.UsageTriggered = true
		}
	}
	return meta
}

func checkRequestEnvelopeCompatibility(t *testing.T, body []byte) {
	t.Helper()
	before := bytes.Clone(body)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	finish := beginRequestEnvelopeRead(c, body)
	defer finish()
	scope := requestEnvelopeScope(c, body)
	wantInstallation := referenceFindInstallationID(body, 0)
	require.Equal(t, referenceContentSessionSeed(body), deriveContentSessionSeedWithScope(body, scope))
	require.Equal(t, wantInstallation, findDownstreamInstallationID(body, 0))
	require.Equal(t, wantInstallation, resolveDownstreamInstallationID(nil, body, scope))
	require.Equal(t, wantInstallation, resolveDownstreamInstallationID(nil, body, scope))
	headers := http.Header{"X-Codex-Installation-Id": {"header-precedence"}}
	require.Equal(t, "header-precedence", resolveDownstreamInstallationID(headers, body, scope))
	wantCompaction := referenceRequestCompactionMeta(body)
	require.Equal(t, wantCompaction, requestBodyCompactionMeta(body))
	if scope != nil {
		require.Equal(t, wantCompaction, scope.compactionMeta())
	}
	wantInferred := wantCompaction.ProtocolTriggered || inferredSessionHasCompaction(body)
	require.Equal(t, wantInferred, inferredSessionCompactionForContext(c, body))
	wantMetadata := readSessionGraphBodyMetadata(body)
	gotMetadata := readRequestSessionGraphBodyMetadata(c, body)
	require.Equal(t, wantMetadata.validated, gotMetadata.validated)
	require.Equal(t, wantMetadata.frame, gotMetadata.frame)
	require.Equal(t, wantMetadata.client.Raw, gotMetadata.client.Raw)
	require.Equal(t, wantMetadata.nested.Raw, gotMetadata.nested.Raw)
	require.Equal(t, before, body)
}

func FuzzRequestEnvelopeProjectionCompatibility(f *testing.F) {
	for _, raw := range []string{
		`{"input":[{"type":"message","content":"opaque"}],"client_metadata":{"installation_id":"device"}}`,
		`{"input":[{"type":"compaction_trigger"},{"type":"context_compaction"}]}`,
		`{"input":{"type":"compaction"}}`,
		`{"input":[{"type":"message","content":{"type":"compaction_trigger"}}]}`,
		`{"input":[{"type":"message","type":"compaction"}],"input":[{"type":"compaction"}]}`,
		`{"in\u0070ut":[{"t\u0079pe":" COMPACTION "}],"client_metadata":{"installation_id":"first"},"client_metadata":{"installation_id":"second"}}`,
		`{"type":"response.create","response":{"client_metadata":{"installation_id":"nested","session_id":"s"}}}`,
		`{"type":"response.create","response":{},"response":{"client_metadata":{"installation_id":"nested"}}}`,
		`{"x-codex-turn-metadata":"{\"installation_id\":\"embedded\"}","client_metadata":{"x-codex-turn-metadata":"{\"request_kind\":\"compaction\"}"}}`,
		`{"installation_id":null,"x_codex_installation_id":123}`, `{}`, `[]`, `null`,
		`{"input":[`, `"{\"installation_id\":\"quoted\"}"`,
	} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		checkRequestEnvelopeCompatibility(t, raw)
		// Force the large-envelope path, preserving duplicate keys and malformed
		// payloads instead of round-tripping them through a map.
		body := bytes.TrimSpace(raw)
		if len(body) > 0 && body[0] == '{' {
			padded := []byte(`{"padding":"` + strings.Repeat("x", 40<<10) + `",`)
			padded = append(padded, body[1:]...)
			checkRequestEnvelopeCompatibility(t, padded)
		}
	})
}
