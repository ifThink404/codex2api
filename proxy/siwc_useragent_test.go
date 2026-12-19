package proxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCUserAgentHotUpdateAndNativeIsolation(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	settings := old
	settings.CodexUserAgentConfig = "{}"
	ApplyRuntimeSettings(settings)
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "first"))
	require.Equal(t, defaultSIWCUserAgent, m.snapshot()[0].Header.Get("User-Agent"))
	settings.CodexUserAgentConfig = `{"siwc_user_agent":"  OpenAI/JS custom  "}`
	ApplyRuntimeSettings(settings)
	second := siwcTestCall(t, e, a, t.Name(), siwcTestBody(first, "second"))
	require.Equal(t, "OpenAI/JS custom", m.snapshot()[1].Header.Get("User-Agent"))
	require.False(t, gjson.GetBytes(m.snapshot()[1].Body, "previous_response_id").Exists())
	_, _, nativeOverride := codexUserAgentFromConfig(CurrentRuntimeSettings().CodexUserAgentConfig, a.ID(), "")
	require.False(t, nativeOverride)
	require.Equal(t, defaultBPSWordUserAgent, bpsWordUserAgent())
	settings.CodexUserAgentConfig = `{"siwc_user_agent":""}`
	ApplyRuntimeSettings(settings)
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(second, "third"))
	require.Equal(t, defaultSIWCUserAgent, m.snapshot()[2].Header.Get("User-Agent"))
	for _, req := range m.snapshot() {
		require.Equal(t, "ws", req.Transport)
		require.Equal(t, "Bearer mock-token", req.Header.Get("Authorization"))
		require.Empty(t, req.Header.Get("Originator"))
	}
}

func TestSIWCUserAgentChangeOpensNewWSWithHistory(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	settings := old
	settings.CodexUserAgentConfig = "{}"
	ApplyRuntimeSettings(settings)
	e, a, m := siwcTestRuntime(t)
	first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "first"))
	second := siwcTestCall(t, e, a, t.Name(), siwcTestBody(first, "second"))
	settings.CodexUserAgentConfig = `{"siwc_user_agent":"OpenAI/JS custom"}`
	ApplyRuntimeSettings(settings)
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(second, "third"))
	seen := m.snapshot()
	require.Equal(t, seen[0].Connection, seen[1].Connection)
	require.NotEqual(t, seen[1].Connection, seen[2].Connection)
	require.Equal(t, defaultSIWCUserAgent, seen[0].Header.Get("User-Agent"))
	require.Equal(t, "OpenAI/JS custom", seen[2].Header.Get("User-Agent"))
	require.False(t, gjson.GetBytes(seen[2].Body, "previous_response_id").Exists())
	require.Len(t, gjson.GetBytes(seen[2].Body, "input").Array(), 5)
}

func TestSIWCUserAgentRejectsInvalidHeader(t *testing.T) {
	for _, value := range []string{"a\r\nInjected: yes", "a\x00b", strings.Repeat("a", 2049)} {
		raw, err := json.Marshal(map[string]string{"siwc_user_agent": value})
		require.NoError(t, err)
		_, err = NormalizeCodexUserAgentConfigJSON(string(raw))
		require.Error(t, err)
	}
}
