package proxy

import (
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func siwcDetailedTestCall(t *testing.T, e *siwcExecutor, a *auth.Account, owner, body string) (*siwcContinuationDiagnostic, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ensureTransportTrace(context.Background()), 10*time.Second)
	defer cancel()
	resp, err := e.execute(ctx, a, []byte(body), "proxy-a", owner, "session-a")
	require.NoError(t, err)
	require.Equal(t, 200, resp.StatusCode)
	defer resp.Body.Close()
	var id string
	err = ReadSSEStreamWithEvent(resp.Body, func(_ string, data []byte) bool {
		if gjson.GetBytes(data, "type").String() == "response.completed" {
			id = gjson.GetBytes(data, "response.id").String()
			return false // match callers that finalize logs before reading EOF
		}
		return true
	})
	require.NoError(t, err)
	require.NotEmpty(t, id)
	return snapshotUpstreamTrace(ctx).Transport.SIWC, id
}

func TestSIWCDetailedDiagnosticsTrackFilesAcrossWSHTTPWS(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	body := `{"model":"gpt-6-astra","input":[{"role":"user","content":[{"type":"input_file","filename":"sensitive.pdf","file_data":"data:application/pdf;base64,JVBERi0="},{"type":"input_image","image_url":"data:image/png;base64,iVBORw=="}]}],"stream":true}`
	first, id := siwcDetailedTestCall(t, e, a, t.Name(), body)
	require.Equal(t, 1, first.Attachments.Sent.Files)
	require.Equal(t, 1, first.Attachments.Sent.Images)
	require.Zero(t, first.Attachments.Reused.Files)
	require.Equal(t, "response.completed", first.Websocket.TerminalEvent)
	require.Equal(t, 3, first.Websocket.EventsReceived)
	require.Equal(t, 101, first.Websocket.HandshakeStatus)
	require.NotEmpty(t, first.Websocket.ConnectionID)
	second, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "read the PDF"))
	require.Equal(t, "ws_delta", second.Result)
	require.Zero(t, second.Attachments.Sent.Files)
	require.Zero(t, second.Attachments.Sent.Images)
	require.Equal(t, 1, second.Attachments.Reused.Files)
	require.Equal(t, 1, second.Attachments.Reused.Images)
	require.Equal(t, first.Websocket.ConnectionID, second.Websocket.ConnectionID)
	a.SIWCTransport = "http"
	third, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "an HTTP message"))
	require.Equal(t, "http_full_history", third.Result)
	require.Equal(t, *third.Attachments.Full, third.Attachments.Sent)
	require.Zero(t, *third.Attachments.Reused)
	require.Nil(t, third.Websocket, "a direct HTTP attempt must not inherit WS diagnostics")
	a.SIWCTransport = "auto"
	fourth, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "remember both"))
	require.Equal(t, "ws_delta", fourth.Result)
	require.Equal(t, 1, fourth.Attachments.Reused.Files)
	require.Equal(t, 1, fourth.Attachments.Reused.Images)
	require.Zero(t, fourth.Attachments.Sent.Files)
	require.Equal(t, first.Websocket.ConnectionID, fourth.Websocket.ConnectionID)
	seen := m.snapshot()
	require.Len(t, seen, 4)
	require.NotContains(t, string(seen[1].Body), "file_data")
	require.Contains(t, string(seen[2].Body), "file_data")
	require.NotContains(t, string(seen[3].Body), "file_data")
	encoded, err := json.Marshal(fourth)
	require.NoError(t, err)
	for _, secret := range []string{"sensitive.pdf", "JVBERi0=", "iVBORw==", "mock-token", "resp_siwc_"} {
		require.NotContains(t, string(encoded), secret)
	}
}

func TestSIWCDetailedDiagnosticsRecoveryRecountsResentFiles(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	body := `{"model":"gpt-6-astra","input":[{"role":"user","content":[{"type":"input_file","filename":"sensitive.pdf","file_data":"data:application/pdf;base64,JVBERi0="}]}],"stream":true}`
	first, id := siwcDetailedTestCall(t, e, a, t.Name(), body)
	m.rejectPrevious.Store(true)
	second, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "continue"))
	require.Equal(t, "ws_full_history_recovery", second.Result)
	require.Equal(t, 1, second.Attachments.Sent.Files)
	require.Zero(t, second.Attachments.Reused.Files)
	require.Equal(t, 1, second.Websocket.RecoveryAttempts)
	require.NotEqual(t, first.Websocket.ConnectionID, second.Websocket.ConnectionID)
	require.Equal(t, "response.completed", second.Websocket.TerminalEvent)
	require.Equal(t, 4, second.Websocket.EventsReceived)
	require.Empty(t, second.Websocket.FailureStage)
}

func TestSIWCDetailedDiagnosticsDistinguishWSFailures(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		status, closeBefore, closeAfter int
		stage, last                     string
		events                          int
	}{
		{"handshake_rejection", 403, 0, 0, "handshake", "", 0},
		{"before_inference", 0, 1011, 0, "retry_read_initial", "codex.response.metadata", 2},
		{"stream_closed", 0, 0, 1000, "upstream_read", "response.created", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			m.handshakeStatus.Store(int64(tc.status))
			// A single 1011 before inference now retries once on a fresh socket;
			// close persistently here to keep covering the terminal failure shape.
			if tc.closeBefore == 1011 {
				m.closeBeforeEventsAlways.Store(int64(tc.closeBefore))
			} else {
				m.closeBeforeEvents.Store(int64(tc.closeBefore))
			}
			m.closeAfterCreated.Store(int64(tc.closeAfter))
			m.metadataBeforeEvents.Store(true)
			ctx := ensureTransportTrace(context.Background())
			resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "sensitive prompt")), "", t.Name(), "session")
			if resp != nil {
				_, readErr := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if tc.closeAfter != 0 {
					require.Error(t, readErr)
				}
			} else {
				require.Error(t, err)
			}
			d := snapshotUpstreamTrace(ctx).Transport.SIWC.Websocket
			require.NotNil(t, d)
			require.Equal(t, tc.stage, d.FailureStage)
			require.Equal(t, tc.last, d.LastEvent)
			require.Equal(t, tc.events, d.EventsReceived)
			require.Empty(t, d.TerminalEvent)
			require.Equal(t, tc.closeBefore+tc.closeAfter, d.CloseCode)
			require.False(t, d.ContextCanceled)
			require.Equal(t, tc.status == 0, d.PayloadWritten)
		})
	}
}

func TestSIWCDetailedDiagnosticsSurviveHTTPFallback(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	m.metadataBeforeEvents.Store(true)
	m.closeBeforeEvents.Store(int64(ws.StatusMessageTooBig))
	d, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "private"))
	require.Equal(t, "http_full_history", d.Result)
	require.Equal(t, "ws_message_too_big", d.Fallback)
	require.Equal(t, 1009, d.Websocket.CloseCode)
	require.Equal(t, "read_initial", d.Websocket.FailureStage)
	require.Zero(t, *d.Attachments.Reused)
	require.Len(t, m.snapshot(), 2)
}

func TestSIWCDetailedDiagnosticsRecoveryHandshakeDidNotSendFullHistory(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	_, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "history"))
	m.rejectPrevious.Store(true)
	m.handshakeStatus.Store(403)
	ctx := ensureTransportTrace(context.Background())
	resp, err := e.execute(ctx, a, []byte(siwcTestBody(id, "follow up")), "proxy-a", t.Name(), "session-a")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, 403, resp.StatusCode)
	d := snapshotUpstreamTrace(ctx).Transport.SIWC
	require.Equal(t, "ws_full_history_recovery", d.Result)
	require.Equal(t, "recovery_handshake", d.Websocket.FailureStage)
	require.Equal(t, 403, d.Websocket.HandshakeStatus)
	require.False(t, d.Websocket.PayloadWritten)
	require.Empty(t, d.Websocket.ConnectionID)
	require.Len(t, m.snapshot(), 2, "the prepared full history was never sent")
}

func TestSIWCDetailedDiagnosticsDownstreamCancellation(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	ctx := ensureTransportTrace(context.Background())
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "history")), "", t.Name(), "session")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Eventually(t, func() bool {
		d := snapshotUpstreamTrace(ctx).Transport.SIWC.Websocket
		return d != nil && d.ContextCanceled && d.FailureStage == "downstream_write"
	}, time.Second, time.Millisecond)
}

func TestSIWCDetailedDiagnosticsKeepSnapshotsPrivateAndImmutable(t *testing.T) {
	ctx := withSIWCTiming(ensureTransportTrace(context.Background()))
	recordSIWCTransport(ctx, siwcContinuationDiagnostic{Result: "preparing"})
	d := siwcWebsocketDiagnostic{}
	d.event([]byte(`{"type":"private upstream content","headers":{"Authorization":"sensitive-token"}}`))
	d.publish(ctx)
	first := snapshotUpstreamTrace(ctx).Transport.SIWC.Websocket
	require.Equal(t, "other", first.LastEvent)
	d.event([]byte(`{"type":"response.completed"}`))
	d.publish(ctx)
	second := snapshotUpstreamTrace(ctx).Transport.SIWC.Websocket
	require.Equal(t, 1, first.EventsReceived)
	require.Empty(t, first.TerminalEvent)
	require.Equal(t, 2, second.EventsReceived)
	require.Equal(t, "response.completed", second.TerminalEvent)
	encoded, err := json.Marshal(second)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "private")
	require.NotContains(t, string(encoded), "sensitive")
}
