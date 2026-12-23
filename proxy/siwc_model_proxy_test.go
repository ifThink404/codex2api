package proxy

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCModelProxySwitchPreservesFileContinuation(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	e, account, upstream := siwcTestRuntime(t)
	account.SIWCTransport = "auto"
	makeClient := e.client
	wantProxy := "proxy-a"
	e.client = func(proxyURL string) (*http.Client, error) {
		require.Equal(t, wantProxy, proxyURL)
		return makeClient(proxyURL)
	}
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.ModelProxyDisabled = false; return s })
	first := siwcTestCall(t, e, account, t.Name(), `{"model":"gpt-6-astra","input":[{"role":"user","content":[{"type":"input_file","filename":"example.pdf","file_data":"data:application/pdf;base64,JVBERi0="}]}],"stream":true}`)
	wantProxy = ""
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.ModelProxyDisabled = true; return s })
	second := siwcTestCall(t, e, account, t.Name(), siwcTestBody(first, "continue directly"))
	siwcTestCall(t, e, account, t.Name(), siwcTestBody(second, "continue on the direct connection"))
	seen := upstream.snapshot()
	require.Len(t, seen, 3)
	require.NotEqual(t, seen[0].Connection, seen[1].Connection)
	require.Equal(t, seen[1].Connection, seen[2].Connection)
	require.Contains(t, string(seen[1].Body), "file_data", "switching egress must replay recoverable file context")
	require.Equal(t, second, gjson.GetBytes(seen[2].Body, "previous_response_id").String())
	account.SIWCTransport = "http"
	siwcTestCall(t, e, account, t.Name(), siwcTestBody(second, "also use direct HTTP"))
	seen = upstream.snapshot()
	require.Equal(t, "http", seen[3].Transport)
}
