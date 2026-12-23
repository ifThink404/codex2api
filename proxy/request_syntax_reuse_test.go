package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestEnvelopeWithoutEvidenceCaptureRetainsSyntaxOnly(t *testing.T) {
	if !reuseLargeRequestScans {
		t.Skip("legacy scan")
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	body := []byte(`{"input":"` + strings.Repeat("q", 32<<10) + `","model":"test","prompt_cache_key":"a"}`)
	open := beginResponsesIngressRead(c, body)
	defer open()
	// A copy or an unrelated frame is not a provenance proof.
	c.Set(preservedInputSnapshotKey, bytes.Clone(body))
	done := retainResponseFrameFacts(c, body)
	require.Nil(t, responseFrameFactsFor(c, body))
	done()
	c.Set(preservedInputSnapshotKey, body)
	done = retainResponseFrameFacts(c, body)
	open()
	require.NotNil(t, responseFrameFactsFor(c, body))
	require.Nil(t, ingressRequestBody(c, nil))
	require.Nil(t, responseFrameFactsFor(c, bytes.Clone(body)))
	done()
	require.Nil(t, responseFrameFactsFor(c, body))
	for _, other := range [][]byte{
		bytes.Replace(body, []byte(`"test"`), []byte(`"test","mo\u0064el":"ambiguous"`), 1),
		append(bytes.Clone(body), '}'),
	} {
		c.Set(preservedInputSnapshotKey, other)
		release := beginResponsesIngressRead(c, other)
		stop := retainResponseFrameFacts(c, other)
		require.Nil(t, responseFrameFactsFor(c, other))
		stop()
		release()
	}
}

func TestIndexedSessionFieldsRetainFirstKeyAndSeed(t *testing.T) {
	pad := strings.Repeat(`hello \n \" 世界\u2028 \u003c\u003e `, 620)
	for _, input := range []string{
		`[{"role":"user","content":"PAD"}]`,
		`[{"role":"system","content":"s"},{"role":"developer","content":["d"]},{"content":"PAD","role":"user"}]`,
		`[{"type":"additional_tools"},{"role":"user","content":{"x":"PAD"}}]`,
		`[{"role":"user","content":[{"text":"PAD","type":"input_text"}],"role":"assistant"}]`,
		`[{"role":"assistant"},{"role":"user","content":null,"content":"PAD"}]`,
		`[null,"PAD",{"role":"user","content":true}]`,
		`[{"c\u006fntent":"PAD","r\u006fle":"user","content":42}]`,
		`"PAD"`,
	} {
		body := []byte(strings.ReplaceAll(`{"instructions":"a","input":`+input+`,"prompt_cache_key":"  pre\u0066ix  "}`, "PAD", pad))
		require.True(t, json.Valid(body))
		fields, dup := responseObjectView(body)
		require.False(t, dup)
		scope := &requestEnvelopeReadScope{body: body, valid: true, fields: fields}
		require.Equal(t, deriveContentSessionSeedWithScope(body, nil), deriveContentSessionSeedWithScope(body, scope))
		require.Equal(t, inferredConversationAnchor(body), inferredConversationAnchor(body, scope))
	}
	for _, extra := range []string{`"prompt_cache_key":"  hello  "`, `"prompt_cache_k\u0065y":"a","prompt_cache_key":"b"`, `"prompt_cache_key":null`, `"prompt_cache_key":1.24`, `"prompt_cache_key":{"a":1}`, `"other": 4`} {
		body := []byte(`{"a":[{"prompt_cache_key":"nested","v":"` + pad + `"}],` + extra + `}`)
		require.True(t, json.Valid(body))
		require.Equal(t, strings.TrimSpace(gjson.GetBytes(body, "prompt_cache_key").String()), bodyPromptCacheKey(body, true))
	}
}

func TestTierReboundRequiresExactWireAndNeverBorrowsOldStorage(t *testing.T) {
	if !reuseLargeRequestScans || responseParserFor(t.Context()) == standardResponseParser {
		t.Skip("legacy")
	}
	input := strings.Repeat(`text\u003c\n`, 1024)
	body := []byte(`{"model":"gpt-6-astra","input":"` + input + `","instructions":"user"}`)
	original := bytes.Clone(body)
	var r responseRoutingControls
	r.read(nil, body)
	wire := marshalResponseObject(r.fields)
	require.False(t, bytes.Equal(body, wire))
	rebound := map[string]json.RawMessage{}
	require.True(t, matchSIWCObjectWire(r.fields, wire, rebound))
	for k, v := range r.fields {
		require.Equal(t, []byte(v), []byte(rebound[k]))
		require.False(t, sameSIWCForwardBuffer(v, rebound[k]))
	}
	for _, bad := range [][]byte{
		append(bytes.Clone(wire), ' '), wire[:len(wire)-1],
		bytes.Replace(wire, []byte("text"), []byte("nest"), 1),
		bytes.Replace(wire, []byte("text"), []byte(`\u0X`), 1),
		bytes.Replace(wire, []byte(`"user"`), []byte(`"user","instructions":"extra"`), 1),
	} {
		require.False(t, matchSIWCObjectWire(r.fields, bad, map[string]json.RawMessage{}))
	}
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{executor: &siwcExecutor{}})
	for _, candidate := range [][]byte{wire, bytes.Clone(body), body} {
		attempt, out, _ := prepareSIWCAttemptTier(ctx, candidate, "gpt-6-astra", nil, nil, &r)
		valid := readSIWCInboundEnvelope(attempt, out)
		require.NotNil(t, valid)
		require.Equal(t, "gpt-6-astra", valid.value(out, "model"))
		require.True(t, bytes.Equal(valid.fields["input"], r.fields["input"]))
	}
	require.Equal(t, original, body)
}
