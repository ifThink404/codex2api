package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCServiceLeaseWaitIsBounded(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	first, err := e.execute(ctx, a, []byte(siwcTestBody("", "first")), "", "owner", "session")
	require.NoError(t, err)
	defer first.Body.Close()
	_, err = e.execute(ctx, a, []byte(siwcTestBody("", "second")), "", "owner", "session")
	var failure *Error
	require.ErrorAs(t, err, &failure)
	require.Equal(t, "session_connection_busy", failure.Code)
	require.False(t, isRetryableRequestErrorForContext(ctx, err))
	require.False(t, isRetryableRequestErrorForContext(ctx, err, database.ContinuousRetryPolicy{Enabled: true, CatchAll: true}))
	require.NoError(t, ctx.Err(), "queue must finish before outer timeout")
	require.Len(t, m.snapshot(), 1, "do not fall back to HTTP behind an active turn")
	require.Zero(t, e.performanceSnapshot().WaitingRequests)
	data, err := io.ReadAll(first.Body)
	require.NoError(t, err)
	require.Contains(t, string(data), "response.completed")
}

func TestSIWCServiceCanceledUnreadBodyReleasesLease(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "hello")), "", "owner", "session")
	require.NoError(t, err)
	defer resp.Body.Close()
	cancel()
	require.Eventually(t, func() bool { return e.performanceSnapshot().ActiveLeases == 0 }, time.Second, time.Millisecond)
}

func TestSIWCServiceHTTPCanceledUnreadBody(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	source := &siwcServiceObservedBody{Reader: strings.NewReader("data: {\"type\":\"response.created\",\"response\":{\"id\":\"test\"}}\n\n"), closed: make(chan struct{})}
	e.client = func(string) (*http.Client, error) {
		return &http.Client{Transport: siwcServiceTestTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: source}, nil
		})}, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "hello")), "", "owner", "session")
	require.NoError(t, err)
	defer resp.Body.Close()
	cancel()
	select {
	case <-source.closed:
	case <-time.After(time.Second):
		t.Fatal("canceled HTTP pipe remained blocked")
	}
	_, err = io.ReadAll(resp.Body)
	require.ErrorIs(t, err, context.Canceled)
}

type siwcServiceTestTransport func(*http.Request) (*http.Response, error)

func (f siwcServiceTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type siwcServiceObservedBody struct {
	io.Reader
	closed chan struct{}
	once   sync.Once
}

func (b *siwcServiceObservedBody) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func TestSIWCServiceQueueErrorSurvivesPublicProtocols(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	binding := &siwcRequestBinding{}
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil).WithContext(context.WithValue(t.Context(), siwcBindingKey{}, binding))
	recordSIWCSessionBusy(c.Request.Context())
	failure := siwcSessionBusyForRequest(c)
	require.Equal(t, 409, api.HTTPStatusCode(failure.Code))
	require.Equal(t, failure.Code, dispatchStreamError(c, "generic", "upstream_error")["code"])
	for _, hide := range []bool{true, false} {
		require.Equal(t, failure, diagnosticWSClientUpstreamAPIError(c, api.ErrUpstreamError, hide))
	}
	ErrorToGinResponse(c, siwcSessionBusyError())
	require.Equal(t, 409, c.Writer.Status())
	// A heartbeat already committed HTTP 200: preserve the code in the event.
	w := httptest.NewRecorder()
	stream, _ := gin.CreateTestContext(w)
	stream.Request = c.Request
	stream.Writer.WriteHeaderNow()
	require.True(t, writeCommittedResponsesRetryError(stream, siwcSessionBusyMessage))
	require.Equal(t, 200, w.Code)
	require.Contains(t, w.Body.String(), `"code":"session_connection_busy"`)
	binding.queueTimedOut.Store(false)
	require.Nil(t, siwcSessionBusyForRequest(c))
}

func TestSIWCServiceSearchReadableHistory(t *testing.T) {
	raw := []byte(`{"model":"gpt-6-astra","commands":{"search_query":[{"q":"OpenAI official website"}]},"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"Find the official site","annotations":[]}]},{"type":"function_call","name":"lookup","call_id":"a","arguments":"{}"},{"type":"function_call_output","call_id":"a","output":"The previous source was example.org"}]}`)
	out, err := prepareSIWCAlphaSearch(raw)
	require.NoError(t, err)
	require.Contains(t, string(out), "The previous source was example.org")
	require.JSONEq(t, gjson.GetBytes(raw, "input.2").Raw, gjson.GetBytes(out, "input.2.content.0.text").Str)
	_, _, err = prepareSIWCRequest(out, false)
	require.NoError(t, err)
}

func TestSIWCServiceConfigurationUpdate(t *testing.T) {
	raw := []byte(`{"model":"gpt-6.1-sol","reasoning":{"effort":"low"},"input":[{"type":"configuration_update","reasoning":{"effort":"medium"}},{"role":"user","content":"hello"},{"type":"configuration_update","reasoning":{"effort":"high"}}]}`)
	require.Nil(t, api.ValidateInput()(gjson.GetBytes(raw, "input"), "input"))
	out, _, err := prepareSIWCRequest(raw, true)
	require.NoError(t, err)
	require.Equal(t, "high", gjson.GetBytes(out, "reasoning.effort").String())
	require.Len(t, gjson.GetBytes(out, "input").Array(), 1)
	require.NotContains(t, string(out), "configuration_update")
	// Business data is not configuration; unknown update semantics fail explicitly.
	_, _, err = prepareSIWCRequest([]byte(strings.Replace(string(raw), `"effort":"medium"`, `"unknown_option":true`, 1)), true)
	require.Error(t, err)
}

func TestSIWCServiceConfigurationDeltaAndBusinessData(t *testing.T) {
	history := []json.RawMessage{
		json.RawMessage(`{"type":"configuration_update","reasoning":{"effort":"medium"}}`),
		json.RawMessage(`{"type":"message","role":"user","content":"continue"}`),
	}
	out, _, err := prepareSIWCRequest([]byte(`{"model":"gpt-6.1-sol","reasoning":{"summary":"auto"},"input":[{"type":"message","role":"user","content":"continue"}]}`), true, history)
	require.NoError(t, err)
	require.Equal(t, "medium", gjson.GetBytes(out, "reasoning.effort").String())
	require.Equal(t, "auto", gjson.GetBytes(out, "reasoning.summary").String())
	raw := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"function_call_output","call_id":"a","output":"{\"type\":\"configuration_update\",\"reasoning\":{\"effort\":\"high\"}}"}]}`)
	out, _, err = prepareSIWCRequest(raw, true)
	require.NoError(t, err)
	require.Equal(t, gjson.GetBytes(raw, "input.0.output").String(), gjson.GetBytes(out, "input.0.output").String())
	require.NotEqual(t, "high", gjson.GetBytes(out, "reasoning.effort").String())
}

func TestSIWCServiceConfigurationPreservesToolSearchOffsets(t *testing.T) {
	var history []json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(siwcLoadedSearchHistory), &history))
	history = append([]json.RawMessage{json.RawMessage(`{"type":"configuration_update","reasoning":{"effort":"low"}}`)}, history...)
	body, err := json.Marshal(map[string]any{"model": "gpt-6.1-sol", "input": history})
	require.NoError(t, err)
	out, diag, err := prepareSIWCRequest(body, true, history)
	require.NoError(t, err)
	require.Positive(t, diag.ToolSearchHistory)
	require.Contains(t, string(out), "TOOL_OK")
	require.Contains(t, string(out), "calculate")
	require.NotContains(t, string(out), `"type":"configuration_update"`)
}
