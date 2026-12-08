package proxy

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"

	ws "github.com/coder/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCAutoFilesSurviveWSHTTPWS(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	body := `{"model":"gpt-6-astra","input":[{"role":"user","content":[{"type":"input_file","filename":"report.pdf","file_data":"data:application/pdf;base64,JVBERi0="},{"type":"input_image","image_url":"data:image/png;base64,iVBORw==","detail":"high"}]}],"tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{}}}],"stream":true}`
	first := siwcTestCall(t, e, a, t.Name(), body)
	second := siwcTestCall(t, e, a, t.Name(), siwcTestBody(first, "read the PDF"))
	a.SIWCTransport = "http"
	third := siwcTestCall(t, e, a, t.Name(), siwcTestBody(second, "remember the HTTP message"))
	a.SIWCTransport = "auto"
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(third, "compare the image and HTTP message"))
	seen := m.snapshot()
	require.Len(t, seen, 4)
	require.JSONEq(t, gjson.Get(body, "input.0").Raw, gjson.GetBytes(seen[0].Body, "input.1").Raw)
	require.Equal(t, "additional_tools", gjson.GetBytes(seen[0].Body, "input.0.type").String())
	require.JSONEq(t, gjson.Get(body, "tools").Raw, gjson.GetBytes(seen[0].Body, "input.0.tools").Raw)
	require.Equal(t, "ws", seen[1].Transport)
	require.Len(t, gjson.GetBytes(seen[1].Body, "input").Array(), 1)
	require.NotContains(t, string(seen[1].Body), "file_data")
	require.NotContains(t, string(seen[1].Body), "image_url")
	require.Equal(t, "http", seen[2].Transport)
	require.False(t, gjson.GetBytes(seen[2].Body, "previous_response_id").Exists())
	require.JSONEq(t, gjson.Get(body, "input.0").Raw, gjson.GetBytes(seen[2].Body, "input.0").Raw)
	require.Equal(t, "ws", seen[3].Transport)
	require.Equal(t, seen[1].Connection, seen[3].Connection)
	require.Equal(t, second, gjson.GetBytes(seen[3].Body, "previous_response_id").String())
	require.NotEqual(t, third, gjson.GetBytes(seen[3].Body, "previous_response_id").String())
	require.Contains(t, string(seen[3].Body), "remember the HTTP message")
	require.NotContains(t, string(seen[3].Body), "file_data")
	require.NotContains(t, string(seen[3].Body), "image_url")
	require.Len(t, gjson.GetBytes(seen[3].Body, "input").Array(), 3)
}

func TestSIWCExpiredContextRecoversOnFreshConnection(t *testing.T) {
	for _, noCode := range []bool{false, true} {
		t.Run(fmt.Sprintf("noCode=%t", noCode), func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = "auto"
			first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "preserve history"))
			m.rejectPrevious.Store(true)
			m.rejectWithoutCode.Store(noCode)
			m.metadataBeforeEvents.Store(true)
			second := siwcTestCall(t, e, a, t.Name(), siwcTestBody(first, "follow up"))
			siwcTestCall(t, e, a, t.Name(), siwcTestBody(second, "continue after recovery"))
			seen := m.snapshot()
			require.Len(t, seen, 4)
			require.NotEqual(t, seen[1].Connection, seen[2].Connection)
			require.False(t, gjson.GetBytes(seen[2].Body, "previous_response_id").Exists())
			require.Len(t, gjson.GetBytes(seen[2].Body, "input").Array(), 3)
			require.Contains(t, string(seen[2].Body), "preserve history")
			require.Equal(t, seen[2].Connection, seen[3].Connection)
			require.Equal(t, second, gjson.GetBytes(seen[3].Body, "previous_response_id").String())
			require.Len(t, gjson.GetBytes(seen[3].Body, "input").Array(), 1)
			require.EqualValues(t, 3, m.responses.Load(), "the rejected delta must not generate another response")
		})
	}
}

func TestSIWCAutoExpiredLargeContextRecoversThroughHTTP(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	e.maxPayload = 1024
	first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", strings.Repeat("file context ", 200)))
	a.SIWCTransport = "auto"
	m.rejectPrevious.Store(true)
	m.metadataBeforeEvents.Store(true)
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(first, "follow up"))
	seen := m.snapshot()
	require.Len(t, seen, 3)
	require.Equal(t, "ws", seen[1].Transport)
	require.Less(t, len(seen[1].Body), e.maxPayload)
	require.Equal(t, "http", seen[2].Transport)
	require.False(t, gjson.GetBytes(seen[2].Body, "previous_response_id").Exists())
	require.Contains(t, string(seen[2].Body), strings.Repeat("file context ", 200))
	require.EqualValues(t, 2, m.responses.Load())
}

func TestSIWCAutoUnsupportedHandshakeFallsBackOnce(t *testing.T) {
	for _, status := range []int{404, 405, 426, 501} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = "auto"
			m.handshakeStatus.Store(int64(status))
			siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "hello"))
			require.EqualValues(t, 1, m.handshakes.Load())
			seen := m.snapshot()
			require.Len(t, seen, 1)
			require.Equal(t, "http", seen[0].Transport)
			require.EqualValues(t, 1, m.responses.Load())
		})
	}
}

func TestSIWCSizeCloseFallsBackOnlyBeforeInferenceEvents(t *testing.T) {
	for _, started := range []bool{false, true} {
		t.Run(fmt.Sprintf("inferenceStarted=%t", started), func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = "auto"
			m.metadataBeforeEvents.Store(true)
			if started {
				m.closeAfterCreated.Store(int64(ws.StatusMessageTooBig))
			} else {
				m.closeBeforeEvents.Store(int64(ws.StatusMessageTooBig))
			}
			resp, err := e.execute(context.Background(), a, []byte(siwcTestBody("", "hello")), "", t.Name(), "session")
			require.NoError(t, err)
			defer resp.Body.Close()
			data, err := io.ReadAll(resp.Body)
			seen := m.snapshot()
			if started {
				require.Error(t, err)
				require.Equal(t, ws.StatusMessageTooBig, ws.CloseStatus(err))
				require.Len(t, seen, 1)
				require.Contains(t, string(data), "response.created")
				require.NotContains(t, string(data), "response.completed")
			} else {
				require.NoError(t, err)
				require.Len(t, seen, 2)
				require.Equal(t, "http", seen[1].Transport)
				require.Contains(t, string(data), "response.completed")
			}
			require.EqualValues(t, 1, m.responses.Load())
		})
	}
}

// The live public endpoint emits output_item.done but an empty terminal output.
// Both HTTP replay and WS recovery need the real messages and tool calls.
func TestSIWCEmptyTerminalOutputPreservesToolAndMessageHistory(t *testing.T) {
	for _, mode := range []string{"ws", "http"} {
		t.Run(mode, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = mode
			m.emptyTerminalOutput.Store(true)
			m.output = []byte(`[{"id":"rs_1","type":"reasoning","encrypted_content":"opaque-reasoning","summary":[]},{"id":"fc_1","type":"function_call","name":"js","namespace":"functions","call_id":"call_1","arguments":"{\"n\":9007199254740993}","vendor_integer":9007199254740993},{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"output_text","text":"remember this answer"}],"phase":"final_answer"}]`)
			first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "first"))
			// Force full replay across transports rather than relying on the live
			// connection to hide a missing local history item.
			if mode == "ws" {
				a.SIWCTransport = "http"
			} else {
				a.SIWCTransport = "ws"
			}
			siwcTestCall(t, e, a, t.Name(), fmt.Sprintf(`{"model":"gpt-6-astra","previous_response_id":%q,"input":[{"type":"function_call_output","call_id":"call_1","output":"done"}],"stream":true}`, first))
			seen := m.snapshot()
			require.Len(t, seen, 2)
			replay := seen[1].Body
			require.False(t, gjson.GetBytes(replay, "previous_response_id").Exists())
			require.Len(t, gjson.GetBytes(replay, "input").Array(), 5)
			require.Equal(t, "opaque-reasoning", gjson.GetBytes(replay, "input.1.encrypted_content").String())
			require.Equal(t, "functions", gjson.GetBytes(replay, "input.2.namespace").String())
			require.Equal(t, "call_1", gjson.GetBytes(replay, "input.2.call_id").String())
			require.Equal(t, `{"n":9007199254740993}`, gjson.GetBytes(replay, "input.2.arguments").String())
			require.Equal(t, "9007199254740993", gjson.GetBytes(replay, "input.2.vendor_integer").Raw)
			require.Equal(t, "remember this answer", gjson.GetBytes(replay, "input.3.content.0.text").String())
			require.Equal(t, "call_1", gjson.GetBytes(replay, "input.4.call_id").String())
		})
	}
}

func TestSIWCNonstreamEmptyTerminalReturnsCollectedOutput(t *testing.T) {
	for _, mode := range []string{"ws", "http"} {
		t.Run(mode, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = mode
			m.emptyTerminalOutput.Store(true)
			ctx := context.WithValue(context.Background(), siwcBindingKey{}, &siwcRequestBinding{executor: e, owner: t.Name(), session: "session"})
			resp, err := ExecuteSIWCRequest(ctx, a, []byte(`{"model":"gpt-6-astra","input":"hello","stream":false}`), "")
			require.NoError(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, "ok", gjson.GetBytes(body, "output.0.content.0.text").String())
			require.EqualValues(t, 12, gjson.GetBytes(body, "usage.input_tokens_details.cached_tokens").Int())
		})
	}
}

func TestSIWCHTTPFallbackDiagnosticsSurviveNewTraceAttempt(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	m.handshakeStatus.Store(426)
	ctx := ensureTransportTrace(context.Background())
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "hello")), "", t.Name(), "session")
	require.NoError(t, err)
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	var diag *siwcContinuationDiagnostic
	UpstreamTransportObserver(ctx).update(func(d *UpstreamTransportDiagnostic) { diag = d.SIWC })
	require.NotNil(t, diag)
	require.Equal(t, "http_full_history", diag.Result)
	require.Equal(t, "http", diag.Transport)
	require.Equal(t, "ws_handshake_unavailable", diag.Fallback)
}
