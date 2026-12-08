package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

func TestSIWCFinalWebsocketErrorsAndCloseArePrivate(t *testing.T) {
	for _, audited := range []bool{false, true} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			failure := api.NewAPIError("siwc_response_context_unavailable", "SIWC private context", api.ErrorTypeInvalidRequest)
			if audited {
				c, _ := gin.CreateTestContext(w)
				c.Request = r
				c.Set("responses_client_stream_id", "stream-1")
				_ = writeAuditedResponsesWSError(c, conn, failure)
			} else {
				_ = writeResponsesWSError(conn, failure)
			}
			closeResponsesWS(conn, websocket.CloseInternalServerErr, "SIWC internal close reason")
		}))
		conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
		require.NoError(t, err)
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
		_, data, err := conn.ReadMessage()
		require.NoError(t, err)
		require.NotContains(t, strings.ToLower(string(data)), "siwc")
		require.Contains(t, string(data), "response_context_unavailable")
		_, _, err = conn.ReadMessage()
		var closed *websocket.CloseError
		require.ErrorAs(t, err, &closed)
		require.Equal(t, websocket.CloseInternalServerErr, closed.Code)
		require.NotContains(t, strings.ToLower(closed.Text), "siwc")
		_ = conn.Close()
		server.Close()
	}
}

func TestSIWCFinalLocalSSEErrorsArePrivate(t *testing.T) {
	c, recorder, _ := upstreamErrorDiagnosticTestContext(t)
	c.Writer.WriteHeader(http.StatusOK)
	c.Writer.Flush()
	raw := api.NewAPIError("siwc_response_context_unavailable", "SIWC private context", api.ErrorTypeInvalidRequest)
	require.True(t, writeCommittedResponsesLocalError(c, raw))
	require.Contains(t, recorder.Body.String(), "response.failed")
	require.Contains(t, recorder.Body.String(), "response_context_unavailable")
	require.NotContains(t, strings.ToLower(recorder.Body.String()), "siwc")
	require.Equal(t, api.ErrorCode("siwc_response_context_unavailable"), raw.Code)
}
