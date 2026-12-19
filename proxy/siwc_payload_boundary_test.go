package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCAutoLargerBootstrapKeepsContinuation(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", strings.Repeat("x", 10<<20)))
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(first, "continue"))
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, "ws", seen[0].Transport, "a supported bootstrap must not permanently strand this history on HTTP")
	require.Equal(t, "ws", seen[1].Transport)
	require.Equal(t, seen[0].Connection, seen[1].Connection)
	require.Equal(t, first, gjson.GetBytes(seen[1].Body, "previous_response_id").String())
	require.Less(t, len(seen[1].Body), 1024)
}

func TestSIWCAutoOversizeBootstrapStillUsesHTTP(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	siwcTestCall(t, e, a, t.Name(), siwcTestBody("", strings.Repeat("x", 16<<20)))
	seen := mock.snapshot()
	require.Len(t, seen, 1)
	require.Equal(t, "http", seen[0].Transport)
	require.Zero(t, mock.handshakes.Load(), "do not upload an oversized frame just to receive 1009")
}

type siwcSlowUploadConn struct{ net.Conn }

func (c *siwcSlowUploadConn) Write(p []byte) (int, error) {
	if len(p) > 1024 {
		time.Sleep(3 * time.Millisecond)
	}
	return c.Conn.Write(p)
}

func TestSIWCWriteFailurePreservesPeerCloseWithoutRetry(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		conn, err := ws.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		conn.SetReadLimit(1024)
		_, _, _ = conn.Read(r.Context()) // Reject while the client is still writing.
	}))
	defer server.Close()
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &siwcSlowUploadConn{Conn: conn}, nil
	}}
	defer transport.CloseIdleConnections()
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return &http.Client{Transport: transport}, nil }
	ctx, cancel := context.WithTimeout(ensureTransportTrace(context.Background()), 5*time.Second)
	defer cancel()
	response, err := e.execute(ctx, a, []byte(siwcTestBody("", strings.Repeat("x", 1<<20))), "", t.Name(), "root")
	if response != nil {
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
	}
	require.Error(t, err)
	diag := snapshotUpstreamTrace(ctx).Transport.SIWC.Websocket
	require.NotNil(t, diag)
	require.Equal(t, "write", diag.FailureStage)
	require.Equal(t, 1009, diag.CloseCode, "net.ErrClosed from writing must not hide the reader's peer close")
	require.Equal(t, "websocket_close", diag.Failure.Kind)
	require.Equal(t, ws.StatusMessageTooBig, ws.CloseStatus(err))
	require.EqualValues(t, 1, requests.Load(), "partial writes never trigger an automatic replay")
}
