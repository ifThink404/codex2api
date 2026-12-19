package proxy

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestNativeCapabilityFactsRespectFrameAndControlChanges(t *testing.T) {
	if !reuseLargeRequestScans {
		t.Skip("legacy scan")
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	if ginResponseParser(c) != preparedResponseParser {
		t.Skip("legacy reader")
	}
	for _, caseData := range []struct{ input, reason string }{
		{`[{"type":"function_call_output","output":"{\"type\":\"audio\"}"}]`, ""},
		{`[{"content":[{"type":"INPUT_AUDIO"}]}]`, "audio"},
		{`[{"type":"configuration_update","reasoning":{"effort":"disabled"}}]`, "persistent"},
		{`[{"type":"reasoning","effort":"disabled"},{"type":"audio_url"}]`, "audio"},
		{`[{"type":"message","content":[{"type":"text","text":"audio"}]}]`, ""},
	} {
		b := []byte(`{"model":"gpt-6.3-astra","input":` + caseData.input + `,"extra":"` + strings.Repeat("Z", 8192) + `"}`)
		in := bytes.Clone(b)
		c.Set(ingressRequestBodyContextKey, b)
		finish := beginResponsesIngressRead(c, b)
		got, reason := detectNativeCapabilityFor(c, nil, "", "", b)
		require.Equal(t, caseData.reason, reason)
		require.Equal(t, reason != "", got)
		s := requestEnvelopeScope(c, b)
		require.NotNil(t, s)
		require.True(t, s.nativeInput.scanned)
		release := retainResponseFrameFacts(c, b)
		finish()
		require.Nil(t, requestEnvelopeScope(c, b))
		require.True(t, nativeBodyFor(c, b).input.scanned)
		require.False(t, nativeBodyFor(c, bytes.Clone(b)).input.scanned)
		h := http.Header{}
		h.Set(codexTurnMetadataHeader, `{"reasoning_effort":"persistent"}`)
		_, r := detectNativeCapabilityFor(c, h, "", "", b)
		if caseData.reason != "audio" {
			require.Equal(t, "persistent", r)
		}
		_, r = detectNativeCapabilityFor(c, h, "gpt-6.3-astra-ultra", "gpt-6.3-astra", b)
		if caseData.reason == "audio" {
			require.Equal(t, "audio", r)
		} else {
			require.Empty(t, r)
		}
		again, r := detectNativeCapabilityFor(c, nil, "", "", b)
		require.Equal(t, got, again)
		require.Equal(t, reason, r)
		changed := bytes.ReplaceAll(b, []byte("gpt-6.3-astra"), []byte("gpt-6.2-astra"))
		other, _ := detectNativeCapabilityFor(c, h, "", "", changed)
		require.False(t, other)
		require.Equal(t, in, b)
		release()
		require.False(t, nativeBodyFor(c, b).input.scanned)
	}
}

func TestNativeCapabilityProjectionMatchesUnscopedReader(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	for _, v := range []struct{ fields, reason string }{
		{`"input":[{"ty\u0070e":"a\u0075dio"}]`, ""},
		{`"input":[{"ty\u0070e":"a\u0075dio"}],"hint":"AUDIO"`, "audio"},
		{`"input":[{"type":"audio","type":"text"}]`, "audio"},
		{`"input":[{"type":"text","type":"audio"}]`, ""},
		{`"input":[{"content":null,"content":[{"type":"input_audio"}]}]`, ""},
		{`"input":[],"messages":[{"content":[{"type":"audio_url"}]}]`, "audio"},
		{`"input":[],"input":[{"type":"audio"}]`, ""},
		{`"in\u0070ut":[{"content":[{"type":"InPut_AuDio"}]}]`, "audio"},
		{`"input":[{"type":"reasoning","reasoning":{"effort":"PERSISTENT"}}]`, "persistent"},
		{`"input":[{"type":"configuration_update","reasoning":{"effort":"disabled"}}],"reasoning":{"effort":"ultra"}`, ""},
		{`"input":[{"type":"reasoning","effort":"high","reasoning":{"effort":"persistent"}}]`, ""},
		{`"messages":[{"type":"reasoning","effort":"disabled"}]`, ""},
		{`"input":[{"type":"message","content":[{"content":[{"type":"audio"}]}]}]`, ""},
		{`"input":[{"type":"function_call_output","output":{"content":[{"type":"audio"}]}}]`, ""},
		{`"input":"audio","reasoning":{"effort":"medium"},"reasoning_effort":"persistent"`, ""},
		{`"input":null,"reasoning_effort":"persistent"`, "persistent"},
		{`"client_metadata":{"x-codex-turn-metadata":"{\"reasoning_effort\":\"persistent\"}"}`, "persistent"},
	} {
		for _, width := range []int{1, 8192} {
			b := []byte(`{"model":"gpt-6.3-astra","pad":"` + strings.Repeat(" ", width) + `",` + v.fields + `}`)
			finish := beginResponsesIngressRead(c, b)
			got, reason := detectNativeCapabilityFor(c, nil, "", "", b)
			finish()
			require.Equal(t, v.reason, reason, v.fields)
			require.Equal(t, v.reason != "", got, v.fields)
			_, reason = detectNativeCapabilityRequest(nil, "", "", b)
			require.Equal(t, v.reason, reason, v.fields)
		}
	}
}

func TestNativeFactsSurviveOnlyMatchingForwardSource(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	if !reuseLargeRequestScans || ginResponseParser(c) != preparedResponseParser {
		t.Skip("legacy reader")
	}
	body := []byte(`{"model":"gpt-6.3-astra","input":[{"type":"message","content":[{"type":"input_audio"}]}],"pad":"` + strings.Repeat("z", 8200) + `"}`)
	finish := beginResponsesIngressRead(c, body)
	_, reason := detectNativeCapabilityFor(c, nil, "", "", body)
	require.Equal(t, "audio", reason)
	state := prepareSIWCForwardState(c, body, "all")
	finish()
	require.NotNil(t, state)
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), siwcForwardKey{}, state))
	require.True(t, nativeBodyFor(c, body).input.audio)
	require.False(t, nativeBodyFor(c, state.controls).input.scanned)
	_, reason = detectNativeCapabilityFor(c, nil, "", "", state.controls)
	require.Empty(t, reason)
	replaced := bytes.Replace(body, []byte("input_audio"), []byte("input_image"), 1)
	require.False(t, nativeBodyFor(c, replaced).input.scanned)
	_, reason = detectNativeCapabilityFor(c, nil, "", "", replaced)
	require.Empty(t, reason)
}
