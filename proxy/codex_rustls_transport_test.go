package proxy

import (
	"net/http"
	"os"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/internal/codextransport"
	"github.com/stretchr/testify/require"
)

func TestDeletingTransportEnvironmentSelectsRustlsEverywhere(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "utls_chrome")
	account := &auth.Account{DBID: 9494401}
	legacy := getPooledClient(account, "")
	require.IsType(t, &utlsRoundTripper{}, legacy.Transport)
	t.Cleanup(func() { recyclePooledClient(account, ""); legacy.CloseIdleConnections() })
	require.NoError(t, os.Unsetenv("CODEX_TRANSPORT_MODE"))
	require.Equal(t, codextransport.Profile, codexTransportModeFromEnv())
	current := getPooledClient(account, "")
	require.NotSame(t, legacy, current, "pool key must not reuse the old Chrome client")
	require.IsType(t, &codextransport.Transport{}, current.Transport)
	maintenance := getCodexMaintenanceClient(account, "")
	require.IsType(t, &codextransport.Transport{}, maintenance.Transport)
	defer maintenance.CloseIdleConnections()
	authClient, err := auth.NewSIWCClient("")
	require.NoError(t, err)
	require.IsType(t, &codextransport.Transport{}, authClient.HTTP.Transport)
	pools := siwcTransportPools{}
	defer pools.close()
	for _, handshake := range []bool{false, true} {
		client, err := pools.client("", handshake)
		require.NoError(t, err)
		require.Equal(t, codextransport.Profile, client.Transport.(interface{ WireProfile() string }).WireProfile())
	}
	require.True(t, CodexUsesRustlsTransport(), "native WebSocket TLS must follow the new default too")
}

func TestRustlsProtocolDiagnosticsAreActualResponseValues(t *testing.T) {
	request := transportTestContext()
	client := &http.Client{Transport: protocolDiagnosticRoundTripper{}}
	req, err := http.NewRequestWithContext(request.Request.Context(), "GET", "https://example.invalid", nil)
	require.NoError(t, err)
	resp, err := doTracedUpstreamRequest(client, req, &auth.Account{DBID: 9494402}, "")
	require.NoError(t, err)
	defer resp.Body.Close()
	diagnostic := snapshotUpstreamTrace(req.Context()).Transport
	require.Equal(t, "HTTP/2.0", diagnostic.HTTPProtocol)
	require.Equal(t, codextransport.Profile, diagnostic.HTTPWireProfile)
}

type protocolDiagnosticRoundTripper struct{}

func (protocolDiagnosticRoundTripper) WireProfile() string { return codextransport.Profile }
func (protocolDiagnosticRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Proto: "HTTP/2.0", ProtoMajor: 2, Header: http.Header{}, Body: http.NoBody, Request: req}, nil
}
