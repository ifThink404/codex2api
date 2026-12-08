package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCResponseHeadersRecordedForHTTPAndWebsocket(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, account, mock := siwcTestRuntime(t)
			account.SIWCTransport = mode
			mock.responseHeaders = http.Header{"Set-Cookie": {"__cflb=siwc-handshake-private"}, "X-SIWC-Custom": {"visible"}}
			mock.preamble = []byte(`{"type":"codex.response.metadata","headers":{"set-cookie":["__oailb=siwc-turn-private"],"x-new-metadata":"visible"}}`)
			for turn := 0; turn < 2; turn++ {
				request := transportTestContext()
				resp, err := e.execute(request.Request.Context(), account, []byte(siwcTestBody("", "hello")), "", t.Name(), "session")
				require.NoError(t, err)
				_, err = io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				diagnostic := snapshotUpstreamTrace(request.Request.Context()).Transport
				require.NotNil(t, diagnostic)
				if mode == "http" {
					require.Equal(t, "__cflb=siwc-handshake-private", previewHeaderMap(diagnostic.ResponseHeaders)["set-cookie"].Value)
				} else {
					require.NotNil(t, SIWCResponseDiagnostic(resp).HandshakeHeaders)
					require.Equal(t, "__cflb=siwc-handshake-private", previewHeaderMap(diagnostic.HandshakeResponseHeaders)["set-cookie"].Value)
					require.Equal(t, "__oailb=siwc-turn-private", previewHeaderMap(diagnostic.MetadataResponseHeaders)["set-cookie"].Value)
					require.EqualValues(t, 1, mock.handshakes.Load(), "reused connection must retain administrator handshake metadata")
				}
				encoded, err := json.Marshal(diagnostic)
				require.NoError(t, err)
				require.Contains(t, string(encoded), "siwc-handshake-private")
				if mode == "ws" {
					require.Contains(t, string(encoded), "siwc-turn-private")
				}
			}
		})
	}
}
