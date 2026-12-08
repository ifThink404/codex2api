package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCIdleAnswersPingAndReusesConnection(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	pingNow := make(chan struct{})
	pingResult := make(chan error, 1)
	mock := &siwcMock{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := ws.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		id := mock.connection.Add(1)
		go func() {
			select {
			case <-pingNow:
			case <-r.Context().Done():
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), time.Second)
			defer cancel()
			pingResult <- conn.Ping(ctx)
		}()
		for {
			_, body, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			mock.record("ws", id, body, r.Header)
			for _, event := range mock.events() {
				if conn.Write(r.Context(), ws.MessageText, event) != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(func() { e.close(); server.Close() })
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return server.Client(), nil }
	first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "first"))
	close(pingNow) // The per-request context is canceled and the response is closed.
	select {
	case err := <-pingResult:
		require.NoError(t, err, "idle sockets must still read control frames")
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for upstream Ping")
	}
	require.Len(t, mock.snapshot(), 1, "heartbeat must not send a model request")
	second, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(first, "next turn"))
	require.Equal(t, uint64(1), second.Websocket.Activity.PingsReceived)
	require.NotNil(t, second.Websocket.Activity.LastPingAgoMS)
	require.Equal(t, uint64(1), second.Websocket.CompletedBeforeRequest)
	require.NotNil(t, second.Websocket.SinceLastCompletedMS)
	requests := mock.snapshot()
	require.Len(t, requests, 2)
	require.Equal(t, requests[0].Connection, requests[1].Connection)
}

func TestSIWCIdleCloseReconnectsBeforePayloadWithoutChangingAgent(t *testing.T) {
	for _, code := range []ws.StatusCode{ws.StatusNormalClosure, ws.StatusInternalError} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			e, a, m, _ := siwcMultiRuntime(t)
			connections := make(chan *ws.Conn, 4)
			m.afterResponse = func(conn *ws.Conn) { connections <- conn }
			first, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "retain this history"))
			conn := <-connections
			// The mock's Read loop can close its half after receiving the reply;
			// assert the client's observed code below, not the server's teardown.
			_ = conn.Close(code, "private upstream reason")
			require.Eventually(t, func() bool {
				e.mu.Lock()
				defer e.mu.Unlock()
				for _, p := range e.connections {
					if p.connected.Load() {
						return false
					}
				}
				return true
			}, time.Second, time.Millisecond)
			require.Eventually(t, func() bool {
				e.mu.Lock()
				defer e.mu.Unlock()
				return len(e.connections) == 0 && e.closedReclaims == 1
			}, time.Second, time.Millisecond, "closed idle sockets must release pool capacity immediately")
			second, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "next turn"))
			require.Equal(t, first.Agent.RegistrationID, second.Agent.RegistrationID)
			require.NotEqual(t, first.Websocket.ConnectionID, second.Websocket.ConnectionID)
			require.Equal(t, "upstream_idle_close", second.Websocket.ConnectionOrigin)
			require.EqualValues(t, code, second.Websocket.ReplacedConnectionCloseCode)
			require.Equal(t, first.Websocket.ConnectionID, second.Websocket.ReplacedConnection.ConnectionID)
			require.Equal(t, "websocket_close", second.Websocket.ReplacedConnection.Failure.Kind)
			require.NotEmpty(t, second.Websocket.ReplacedConnection.Failure.CloseReasonHash)
			require.Zero(t, second.Websocket.RecoveryAttempts)
			seen := m.snapshot()
			require.Len(t, seen, 2, "each caller sends exactly one inference")
			require.Contains(t, string(seen[1].Body), "retain this history")
			require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists())
			third, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "continue again"))
			require.Equal(t, second.Websocket.ConnectionID, third.Websocket.ConnectionID)
			require.Zero(t, third.Websocket.ReplacedConnectionCloseCode)
			require.Nil(t, third.Websocket.ReplacedConnection)
		})
	}
}

func TestSIWCIdleMetadataDoesNotBecomeNextResponse(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	connections := make(chan *ws.Conn, 4)
	m.afterResponse = func(conn *ws.Conn) { connections <- conn }
	first, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "first"))
	conn := <-connections
	for _, kind := range []string{"responsesapi.websocket_timing", "codex.rate_limits", "codex.response.metadata"} {
		require.NoError(t, conn.Write(t.Context(), ws.MessageText, []byte(fmt.Sprintf(`{"type":%q}`, kind))))
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	require.NoError(t, conn.Ping(ctx), "metadata must not block idle control-frame handling")
	second, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "next turn"))
	require.Equal(t, first.Websocket.ConnectionID, second.Websocket.ConnectionID)
	require.Equal(t, 3, second.Websocket.EventsReceived)
	require.Equal(t, "response.completed", second.Websocket.TerminalEvent)
}

func TestSIWCReaderStopsOnAbandonedResponseAndPoolClose(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(fmt.Sprint(shutdown), func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			resp, err := e.execute(t.Context(), a, []byte(siwcTestBody("", "first")), "proxy-a", t.Name(), "session-a")
			require.NoError(t, err)
			// Leave the pipe unread so the request goroutine and bounded socket
			// reader are both applying backpressure to the response stream.
			e.mu.Lock()
			var p *siwcConnection
			for _, entry := range e.connections {
				p = entry
			}
			socket := p.socketReader
			e.mu.Unlock()
			require.Eventually(t, func() bool { return p.pendingReadBytes.Load() > 0 }, time.Second, time.Millisecond, "unconsumed stream must expose bounded read-ahead capacity")
			if shutdown {
				e.close()
			} else {
				require.NoError(t, resp.Body.Close())
			}
			select {
			case <-socket.done:
			case <-time.After(time.Second):
				t.Fatal("socket reader did not stop")
			}
			_ = resp.Body.Close()
			require.Zero(t, p.pendingReadBytes.Load(), "read-ahead gauge must release after cancellation/close")
			require.Eventually(t, func() bool {
				e.mu.Lock()
				defer e.mu.Unlock()
				return p.active == 0
			}, time.Second, time.Millisecond)
			if !shutdown {
				siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "later request"))
				seen := m.snapshot()
				require.Len(t, seen, 2)
				require.NotEqual(t, seen[0].Connection, seen[1].Connection)
			} else {
				_, err = io.ReadAll(resp.Body)
				require.Error(t, err)
			}
		})
	}
}
