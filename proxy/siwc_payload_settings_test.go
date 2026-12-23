package proxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCPayloadLimitHotReloadKeepsLiveDelta(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	setLimit := func(limit int) {
		cfg := CurrentRuntimeSettings()
		cfg.SIWCWSMaxPayloadMiB = limit
		ApplyRuntimeSettings(cfg)
	}
	setLimit(8)
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", strings.Repeat("x", 10<<20)))
	setLimit(15)
	second := siwcTestCall(t, e, a, t.Name(), siwcTestBody(first, "keep HTTP after raising the limit"))
	a.SIWCTransport = "ws" // Only an explicit transport override re-enters WS.
	third := siwcTestCall(t, e, a, t.Name(), siwcTestBody(second, "establish WS with complete history"))
	setLimit(1)
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(third, "continue with a small delta"))
	seen := mock.snapshot()
	require.Len(t, seen, 4)
	require.Equal(t, "http", seen[0].Transport)
	require.Equal(t, "http", seen[1].Transport)
	require.Equal(t, "ws", seen[2].Transport)
	require.Greater(t, len(seen[2].Body), 8<<20)
	require.Equal(t, "ws", seen[3].Transport)
	require.Equal(t, seen[2].Connection, seen[3].Connection, "changing the threshold must not retire an established WS")
	require.Equal(t, third, gjson.GetBytes(seen[3].Body, "previous_response_id").String())
	require.Less(t, len(seen[3].Body), 1024)
	require.EqualValues(t, 1, mock.handshakes.Load())
}

func TestSIWCSizeFallbackPreservesEffectivePromptAndCacheKey(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	body := `{"model":"gpt-6-astra","prompt_cache_key":"stable-session-cache","instructions":"Keep private source instructions unchanged.","reasoning":{"effort":"low"},"text":{"format":{"type":"text"},"verbosity":"medium"},"tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{}}}],"input":[{"role":"user","content":[{"type":"input_text","text":"Look at this file"},{"type":"input_file","filename":"report.pdf","file_data":"data:application/pdf;base64,JVBERi0="}]},{"type":"reasoning","encrypted_content":"opaque-history","summary":[]},{"type":"function_call","name":"lookup","call_id":"call_1","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"private result"},{"role":"user","content":"continue"}],"stream":true}`
	siwcTestCall(t, e, a, t.Name(), body)
	// The exact same complete input cannot use the previous output as a prefix.
	// Lowering the limit forces the actual automatic WS-to-HTTP path.
	e.maxPayload = 128
	siwcTestCall(t, e, a, t.Name(), body)
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, "ws", seen[0].Transport)
	require.Equal(t, "http", seen[1].Transport)
	var wsBody, httpBody map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(seen[0].Body, &wsBody))
	require.NoError(t, json.Unmarshal(seen[1].Body, &httpBody))
	require.Equal(t, `"response.create"`, string(wsBody["type"]))
	delete(wsBody, "type")
	delete(wsBody, "stream")
	delete(httpBody, "stream")
	require.Equal(t, len(wsBody), len(httpBody))
	for key, value := range wsBody {
		require.JSONEq(t, string(value), string(httpBody[key]), "effective upstream field %s changed across transports", key)
	}
	require.EqualValues(t, 1, mock.handshakes.Load(), "oversized fallback must not dial or retry WS")
}
