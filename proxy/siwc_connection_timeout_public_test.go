package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCConnectionTimeoutPublicHTTPPreservesInternalCause(t *testing.T) {
	failure := &Error{HTTPStatus: 503, Type: ErrorTypeServerError, Code: "siwc_connection_queue_timeout", Message: "SIWC 等待上游连接超时，请稍后重试", Cause: errSIWCTransportQueueTimeout}
	c, recorder, _ := upstreamErrorDiagnosticTestContext(t)
	ErrorToGinResponse(c, fmt.Errorf("request failed: %w", failure))
	require.Equal(t, 503, recorder.Code)
	require.Equal(t, "codex_connection_queue_timeout", gjson.GetBytes(recorder.Body.Bytes(), "error.code").String())
	require.Equal(t, "codex_connection_queue_timeout: codex 等待上游连接超时，请稍后重试 (caused by: codex connection acquisition timed out)", gjson.GetBytes(recorder.Body.Bytes(), "error.message").String())
	require.NotContains(t, strings.ToLower(recorder.Body.String()), "siwc")
	require.Contains(t, recorder.Body.String(), "caused by: codex connection acquisition timed out")
	state := currentUpstreamErrorDiagnostic(c)
	require.NotNil(t, state)
	require.Equal(t, failure.Code, state.diagnostic.Code)
	require.Contains(t, state.diagnostic.Message, errSIWCTransportQueueTimeout.Error())
	require.ErrorIs(t, failure, errSIWCTransportQueueTimeout)
	require.Equal(t, "siwc_connection_queue_timeout", failure.Code)
	encoded, err := json.Marshal(failure.ToGinH())
	require.NoError(t, err)
	require.Equal(t, "codex_connection_queue_timeout", gjson.GetBytes(encoded, "error.code").String())
	require.Equal(t, "codex 等待上游连接超时，请稍后重试 (caused by: codex connection acquisition timed out)", gjson.GetBytes(encoded, "error.message").String())
}

func TestSIWCConnectionTimeoutPublicSSEAndWS(t *testing.T) {
	for _, code := range []string{"siwc_connection_queue_timeout", "server_error"} {
		raw := `{"code":"` + code + `","type":"server_error","message":"siwc_connection_queue_timeout: SIWC wait (caused by: SIWC connection acquisition timed out)","param":"siwc_private","details":{"cause":"SIWC private"}}`
		for _, envelope := range []string{
			`{"type":"error","error":` + raw + `}`,
			`{"type":"response.failed","response":{"error":` + raw + `}}`,
			`{"type":"response.failed","response":{"status_details":{"error":` + raw + `}}}`,
		} {
			c, recorder, h := upstreamErrorDiagnosticTestContext(t)
			writer := h.newStreamFlushWriter(c, recorder, recorder)
			require.NoError(t, writer.WriteSSEData([]byte(envelope)))
			require.NoError(t, writer.Flush())
			for _, line := range strings.Split(recorder.Body.String(), "\n") {
				if strings.HasPrefix(line, "data: ") {
					require.NotContains(t, strings.ToLower(line), "siwc")
					require.Contains(t, line, "codex_connection_queue_timeout")
				}
			}
			out := publicResponseErrorPayload(nil, []byte(envelope))
			require.NotContains(t, strings.ToLower(string(out)), "siwc")
			require.Contains(t, string(out), "caused by: codex connection acquisition timed out")
			require.Contains(t, string(out), "codex_connection_queue_timeout")
			require.JSONEq(t, string(out), string(publicResponseErrorPayload(nil, out)))
		}
		for _, friendly := range []bool{false, true} {
			original := api.NewAPIError(api.ErrorCode(code), "SIWC connection acquisition timed out", api.ErrorTypeServer)
			out := responsesWSClientUpstreamAPIError(original, friendly)
			wantCode := "server_error"
			if code == "siwc_connection_queue_timeout" {
				wantCode = "codex_connection_queue_timeout"
			}
			require.Equal(t, api.ErrorCode(wantCode), out.Code)
			require.Equal(t, "codex connection acquisition timed out", out.Message)
			require.Contains(t, original.Message, "SIWC")
		}
	}
	// Successful model/tool content is not an error projection target.
	text := []byte(`{"type":"response.output_text.delta","delta":"siwc_connection_queue_timeout"}`)
	require.JSONEq(t, string(text), string(publicResponseErrorPayload(nil, text)))
}

func TestSIWCTransportTimeoutCanOccurWithoutPoolSaturation(t *testing.T) {
	smallSIWCTransportSettings(t)
	base := &http.Transport{MaxConnsPerHost: 10, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	t.Cleanup(base.CloseIdleConnections)
	counters := &siwcTransportCounters{}
	client := &http.Client{Transport: &siwcMeasuredTransport{base: base, counters: counters}}
	_, err := client.Get("http://siwc-test.invalid")
	require.True(t, errors.Is(err, errSIWCTransportQueueTimeout))
	require.EqualValues(t, 1, counters.timeouts.Load())
	require.Zero(t, counters.acquired.Load(), "a stalled dial can time out with an empty pool")
	require.Zero(t, counters.waiting.Load())
}

func TestSIWCConnectionTimeoutPublicHandlers(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, chat := range []bool{false, true} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/chat=%t/stream=%t", transport, chat, stream), func(t *testing.T) {
					h, executor, account, _ := siwcTestHandler(t)
					account.SIWCTransport = transport
					h.store.SetMaxRetries(0)
					h.store.SetMaxRateLimitRetries(0)
					executor.client = func(string) (*http.Client, error) {
						return &http.Client{Transport: siwcQueueRejectRoundTripper{}}, nil
					}
					endpoint := "/v1/responses"
					body := fmt.Sprintf(`{"model":"gpt-6-astra","input":"hello","stream":%t}`, stream)
					if chat {
						endpoint = "/v1/chat/completions"
						body = fmt.Sprintf(`{"model":"gpt-6-astra","messages":[{"role":"user","content":"hello"}],"stream":%t}`, stream)
					}
					recorder := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(recorder)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
					if chat {
						h.ChatCompletions(c)
					} else {
						h.Responses(c)
					}
					require.Equal(t, 503, recorder.Code, recorder.Body.String())
					require.NotContains(t, strings.ToLower(recorder.Body.String()), "siwc")
					require.Contains(t, recorder.Body.String(), "queue full")
					require.Equal(t, "codex_connection_queue_timeout", gjson.GetBytes(recorder.Body.Bytes(), "error.code").String())
				})
			}
		}
	}
}
