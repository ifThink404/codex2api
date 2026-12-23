package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCHTTPTerminalTailAllowsConnectionReuse(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		for _, event := range m.events() {
			_, _ = w.Write(siwcSSEFrame("", event))
		}
		w.(http.Flusher).Flush()
		// Hold back the final HTTP chunk past the terminal SSE event.
		time.Sleep(10 * time.Millisecond)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return server.Client(), nil }
	first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "first"))
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(first, "second"))
	require.EqualValues(t, 1, connections.Load(), "reading the final HTTP chunk preserves the pooled TCP connection")
}

func TestSIWCHTTPTerminalDoesNotWaitForOpenBody(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		for _, event := range m.events() {
			_, _ = w.Write(siwcSSEFrame("", event))
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return server.Client(), nil }
	ctx, cancel := context.WithTimeout(ensureTransportTrace(context.Background()), 2*time.Second)
	defer cancel()
	started := time.Now()
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "first")), "", t.Name(), "root")
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(data), "response.completed")
	require.Less(t, time.Since(started), time.Second)
	trace := snapshotUpstreamTrace(ctx).Transport
	require.NotNil(t, trace)
	require.Empty(t, trace.ErrorStage, "tail cleanup must not relabel a completed response as a transport failure")
}
