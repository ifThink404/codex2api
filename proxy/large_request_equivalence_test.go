package proxy

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestFrameFactsStayWithinOneImmutableRequest(t *testing.T) {
	if !reuseLargeRequestScans {
		t.Skip("legacy scan")
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	for _, suffix := range []string{`"client_metadata":{"title":"example"}`, `"type":"response.create","response":{"client_metadata":{"title":"nested"}}`, `"client_metadata":null`} {
		body := []byte(`{"model":"model-old","previous_response_id":"previous","input":[{"type":"compaction_trigger"},{"role":"user","content":"` + strings.Repeat("x", 36<<10) + `"}],` + suffix + `}`)
		c.Set(ingressRequestBodyContextKey, body)
		closeScope := beginResponsesIngressRead(c, body)
		done := retainResponseFrameFacts(c, body)
		closeScope()
		require.Nil(t, requestEnvelopeScope(c, body))
		require.NotNil(t, responseFrameFactsFor(c, body))
		require.Equal(t, readSessionGraphBodyMetadata(body), readRequestSessionGraphBodyMetadata(c, body))
		require.Equal(t, requestBodyCompactionMeta(body), requestCompactionMetaForBody(c, body))
		copyOfBody := bytes.Clone(body)
		require.Nil(t, responseFrameFactsFor(c, copyOfBody))
		rewritten := bytes.ReplaceAll(body, []byte("model-old"), []byte("model-new"))
		require.Equal(t, "model-new", preparationField(c, rewritten, "model").Str)
		require.Equal(t, "model-old", preparationField(c, body, "model").Str)
		done()
		require.Nil(t, responseFrameFactsFor(c, body))
	}
}

func TestPreparedToolWireEqualsFullAdapter(t *testing.T) {
	pad := strings.Repeat("calendar \\\\ \t \"中文\" <tag> & \n", 2600)
	value, err := json.Marshal(pad)
	require.NoError(t, err)
	for _, item := range []string{
		`{"type":"function_call_output","output":VALUE,"call_id":"x"}`,
		`{"call_id":"x","output":[{"text":VALUE,"type":"input_text"},{"text":"other","type":"input_text"}],"type":"function_call_output"}`,
		`{"type":"function_call_output","output":VALUE,"call_id":"x","call_id":"y"}`,
		`{"type":"function_call_output","output":VALUE,"call_id":"x","extra":{}
        }`,
		`{"type":"function_call_output","output":[{"type":"encrypted_content","encrypted_content":VALUE}],"call_id":"y"}`,
		`{"type":"function_call_output","output":[{"type":"input_text","text":VALUE},{"type":"encrypted_content","encrypted_content":"opaque"}],"call_id":"x"}`,
		`{"type":"agent_message","content":[{"type":"encrypted_content","encrypted_content":VALUE}],"id":900719925474099312345}`,
		`{"type":"reasoning","encrypted_content":VALUE,"summary":[],"value":1.000000000000000001}`,
		`{"type":"agent_message","content":[{"type":"input_text","text":VALUE}]}`,
		`{"type":"function_call","name":"n","encrypted_function_args":[VALUE]}`,
	} {
		raw := []byte(strings.ReplaceAll(`{"model":"gpt-6-astra","input":[{"role":"user","content":"ask"},`+item+`,{"type":"message","role":"assistant","content":[{"type":"text","text":"done"}]}]}`, "VALUE", string(value)))
		original := bytes.Clone(raw)
		require.True(t, json.Valid(raw))
		for _, preserve := range []bool{true, false} {
			opts := openAIResponseOptions{preserveCipher: preserve, callerTextOnly: true}
			decoded, ok := decodeSingleResponsesObject(raw)
			require.True(t, ok)
			full := prepareOpenAIResponsesObject(raw, decoded, opts)
			fields, duplicates := responseObjectView(raw)
			require.False(t, duplicates)
			got := prepareOpenAIResponsesBody(raw, fields, opts)
			if !bytes.Equal(got, full) {
				t.Fatalf("wire changed for %s, preserve=%t", item, preserve)
			}
			require.True(t, bytes.Equal(raw, original))
		}
	}
}

func TestSIWCPriorityAdditionOnlyOnBoundWire(t *testing.T) {
	if !reuseLargeRequestScans || responseParserFor(t.Context()) == standardResponseParser {
		t.Skip("legacy scan")
	}
	withPayloadRules(t, `{"default":[{"params":{"service_tier":"priority"}}]}`)
	binding := &siwcRequestBinding{executor: &siwcExecutor{}, owner: "fixture"}
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, binding)
	for i, extra := range []string{"", `"serviceTier":"fast",`, `"service_tier":"default",`, `"previous_response_id":"r",`, `"model":"duplicate",`} {
		body := []byte(`{` + extra + `"model":"gpt-6-astra","input":[{"role":"user","content":"` + strings.Repeat("x", 40<<10) + `"}]}`)
		original := bytes.Clone(body)
		var routing responseRoutingControls
		routing.read(nil, body)
		expected, wantTier, wantEcho := prepareSIWCServiceTierWithEcho(body, "gpt-6-astra", nil, nil)
		attempt, wire, tier := prepareSIWCAttemptTier(ctx, body, "gpt-6-astra", nil, nil, &routing)
		require.Equal(t, wantTier, tier)
		require.Equal(t, wantEcho, siwcEchoServiceTierFromContext(attempt))
		slot, _ := attempt.Value(siwcTierViewKey{}).(*siwcTierSlot)
		deferred := slot != nil && sameSIWCForwardBuffer(slot.addPriorityFor, wire)
		require.Equal(t, i == 0, deferred)
		if deferred {
			require.False(t, sameSIWCForwardBuffer(slot.addPriorityFor, bytes.Clone(wire)))
			view := readSIWCInboundEnvelope(attempt, wire)
			require.NotNil(t, view)
			require.Nil(t, view.fields["service_tier"])
			view.addPriority = true
			root, _, err := view.historyInput(attempt, wire)
			require.NoError(t, err)
			require.True(t, bytes.Equal(expected, marshalResponseObject(root)))
			require.Nil(t, view.fields["service_tier"])
		} else {
			require.True(t, bytes.Equal(expected, wire))
		}
		require.True(t, bytes.Equal(original, body))
	}
}

func TestEncodedSWArraySpanAndEncryptedWire(t *testing.T) {
	items := []json.RawMessage{json.RawMessage(`{"type":"reasoning","encrypted_content":"original"}`)}
	root := map[string]json.RawMessage{"before": json.RawMessage("1"), "input": json.RawMessage("null"), strings.Repeat("<", 128): json.RawMessage("true"), "z": json.RawMessage("null")}
	encoded, span := encodeSIWCObjectWithArray(nil, root, "input", items)
	require.True(t, json.Valid(encoded))
	require.Equal(t, gjson.GetBytes(encoded, "input").Raw, string(span))
	require.NoError(t, checkEncryptedHistory(items, validatedInputArray(span)))
	encoded[bytes.Index(encoded, []byte("original"))] = 'x'
	require.Error(t, checkEncryptedHistory(items, validatedInputArray(span)))
}

func TestStreamFrameOwnershipAndFieldParity(t *testing.T) {
	for _, k := range []string{"item_id", "content_index", "output_index", "sequence_number", "summary_index", "call_id", "type", "role", "id", "metadata", "headers", "ClienT_MetadaTa", "x_codex_turn_state", "X-CODEX-TURN-METADATA", "X-CodeX-Turn-ſtate", "ſtatus", "Key", "汉字", "a𐍈", "x__codex_turn_state"} {
		norm := strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(k))
		require.Equal(t, norm, privacyField(k))
		require.Equal(t, strings.EqualFold(strings.ReplaceAll(k, "_", "-"), "x-codex-turn-state"), isTurnStateField(k))
		name := strings.ToLower(strings.ReplaceAll(k, "_", "-"))
		want := name == "headers" || name == "metadata" || name == "client-metadata" || name == "x-codex-turn-metadata"
		require.Equal(t, want, isTurnStateContainer(k))
	}
	var scratch siwcPipeFrame
	for _, name := range []string{"response.output_text.delta", "response.future.delta", "response.function_call_arguments.delta", "error", "response.completed"} {
		body := []byte(fmt.Sprintf(`{"type":%q,"delta":"测试"}`, name))
		seen := responseEventType(body)
		clear(body)
		require.Equal(t, name, seen)
		for _, text := range []string{"abc", "line1\nline2\n", strings.Repeat("x", 65<<10)} {
			reader, writer := io.Pipe()
			done := make(chan error, 1)
			go func() { err := scratch.write(writer, seen, []byte(text)); writer.Close(); done <- err }()
			got, err := io.ReadAll(reader)
			require.NoError(t, err)
			require.NoError(t, <-done)
			require.True(t, bytes.Equal(siwcSSEFrame(name, []byte(text)), got))
		}
	}
}

func TestWSReplaySanitizerFastPathKeepsLegacyBytes(t *testing.T) {
	pad := strings.Repeat("z", 12<<10)
	for _, fixture := range []string{
		`{"role":"user","content":"ok"}`,
		`{"type":"function_call","arguments":"{}"}`,
		`{"type":"function_call","arguments":"{bad"}`,
		`{"type":"function_call","arguments":"  "}`,
		`{"type":"functi\u006fn_call","arguments":""}`,
		`{"type":" function_call ","arguments":null}`,
		`{"type":"function_call","arguments":"{}","arguments":""}`,
		`{"type":"function_call_output","call_id":"x","output":"safe"}`,
		`{"type":"message","type":"function_call","call_id":"x","arguments":"["}`,
		`{"type":"tool_search_call","arguments":"{\"query\":\"test\"}"}`,
	} {
		raw := []byte(`[{"type":"message","role":"assistant","content":"` + pad + `"},` + fixture + `]`)
		require.True(t, json.Valid(raw))
		items := responseArrayView(raw)
		if !wsInputNeedsSanitizer(items) && !bytes.Equal(raw, sanitizeResponseCacheInput(raw)) {
			t.Fatalf("incorrectly skipped repair for %s", fixture)
		}
		body := append(append([]byte(`{"input":`), raw...), '}')
		got, err := responsesWSReplayInputWithLookup(body, "scope", nil, true)
		require.Nil(t, err)
		want, marshalErr := json.Marshal(mergeResponsesWSContext(nil, items))
		require.NoError(t, marshalErr)
		require.Equal(t, string(want), got)
		clear(body)
		require.Equal(t, string(want), got)
	}
}

func TestChatCacheRetainsRecentWithinBothLimits(t *testing.T) {
	c := &requestCache{order: list.New(), items: make(map[[32]byte]*list.Element)}
	k := func(n int) [32]byte { return sha256.Sum256([]byte(fmt.Sprint(n))) }
	size := requestCacheMaxBytes / 2
	c.put(k(1), openAIRequest{Model: "a"}, size)
	c.put(k(2), openAIRequest{Model: "b"}, size)
	_, ok := c.get(k(1))
	require.True(t, ok)
	c.put(k(3), openAIRequest{Model: "c"}, size)
	_, ok = c.get(k(2))
	require.False(t, ok)
	require.Equal(t, requestCacheMaxBytes, c.bytes)
	c.put(k(1), openAIRequest{Model: "d"}, size)
	require.Equal(t, requestCacheMaxBytes, c.bytes)
	c.put(k(4), openAIRequest{}, requestCacheMaxBytes+1)
	_, ok = c.get(k(4))
	require.False(t, ok)
	for i := 0; i < requestCacheSize+6; i++ {
		c.put(k(i+10), openAIRequest{}, 1)
	}
	require.Equal(t, requestCacheSize, c.order.Len())
	require.Equal(t, requestCacheSize, len(c.items))
	require.Equal(t, requestCacheSize, c.bytes)
}

func TestPreparedMessagesPreserveExactContent(t *testing.T) {
	text := strings.Repeat("工作日\t\\ \" <> & slide\n", 3500)
	for _, v := range []any{
		"ok", nil, text, strings.Repeat("x", responseProjectionMinBytes-2),
		[]map[string]any{{"type": "text", "text": text}},
		[]map[string]any{{"type": "tool_use", "id": "abc", "name": "calendar", "input": map[string]any{"d": text}}},
	} {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		want := parseAnthropicContent(raw)
		var messages []anthropicMessage
		require.NoError(t, json.Unmarshal([]byte(`[{"role":"user","content": `+string(raw)+` }]`), &messages))
		direct := buildCodexInput(nil, messages, false)
		grok := buildGrokInput(nil, messages)
		prepareAnthropicMessages(messages)
		require.Equal(t, want, messages[0].contentBlocks())
		require.Equal(t, len(raw) >= responseProjectionMinBytes, messages[0].blocks != nil)
		require.Equal(t, direct, buildCodexInput(nil, messages, false))
		require.Equal(t, grok, buildGrokInput(nil, messages))
	}
}
