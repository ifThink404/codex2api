package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestResponsesDeliveryDiagnosticsSeparateGenerationAndDelivery(test *testing.T) {
	for _, scenario := range []struct {
		name        string
		canceled    bool
		writeErr    error
		disposition string
		wantStatus  string
	}{
		{name: "successful write", disposition: "accepted", wantStatus: "write_accepted"},
		{name: "successful terminal flush", disposition: "flushed", wantStatus: "write_flushed"},
		{name: "drain after cancellation", canceled: true, wantStatus: "client_canceled"},
		{name: "terminal write failed", disposition: "accepted", writeErr: errors.New("broken pipe"), wantStatus: "write_failed"},
		{name: "private replay is not delivery", disposition: "buffered", wantStatus: "buffered"},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			request := transportTestContext()
			beginUpstreamTrace(request.Request.Context(), &auth.Account{DBID: 17}, "", true)
			observer := UpstreamTransportObserver(request.Request.Context())
			observer.ResponsesTerminal("response.incomplete", []byte(`{"response":{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":64500,"output_tokens":174},"output":[{"secret":"never log content"}]}}`), scenario.canceled)
			if scenario.disposition != "" {
				observer.ResponsesTerminalWrite(scenario.disposition, scenario.writeErr)
			}
			var ctxErr error
			if scenario.canceled {
				ctxErr = context.Canceled
			}
			observer.ResponsesDeliveryFinished(ctxErr, scenario.writeErr)
			input := &database.UsageLogInput{AccountID: 17, StatusCode: 200, Stream: true}
			populateUpstreamTrace(request, input)
			populateUsageRequestDiagnostics(request, input)
			delivery := gjson.Get(input.RequestDiagnostics, "upstream.stream_delivery")
			require.Equal(test, "response.incomplete", delivery.Get("terminal_event").String())
			require.Equal(test, "incomplete", delivery.Get("response_status").String())
			require.Equal(test, "max_output_tokens", delivery.Get("incomplete_reason").String())
			require.Equal(test, "upstream", delivery.Get("usage_source").String())
			require.Equal(test, scenario.canceled, delivery.Get("usage_received_after_cancel").Bool())
			require.Equal(test, scenario.wantStatus, delivery.Get("downstream_status").String())
			require.NotContains(test, input.RequestDiagnostics, "never log content")
		})
	}
}

func TestResponsesHandlerRecordsIncompleteDeliveryWithoutRetry(test *testing.T) {
	handler, calls := newChatStreamTerminalTestHandler(test, []string{
		`{"type":"response.output_text.delta","delta":"half"}`,
		`{"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[],"usage":{"input_tokens":11,"output_tokens":7,"total_tokens":18}}}`,
	})
	recorder := httptest.NewRecorder()
	request, _ := gin.CreateTestContext(recorder)
	request.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-5.5","stream":true,"input":"hello"}`))
	attachUpstreamTrace(request, handler.store)
	handler.Responses(request)
	require.Equal(test, http.StatusOK, recorder.Code)
	require.Contains(test, recorder.Body.String(), `"type":"response.incomplete"`)
	require.EqualValues(test, 1, calls.Load())
	trace := snapshotUpstreamTrace(request.Request.Context())
	require.NotNil(test, trace.Transport)
	require.NotNil(test, trace.Transport.StreamDelivery)
	require.Equal(test, "incomplete", trace.Transport.StreamDelivery.ResponseStatus)
	require.Equal(test, "write_flushed", trace.Transport.StreamDelivery.DownstreamStatus)
	require.Equal(test, "flushed", trace.Transport.StreamDelivery.TerminalWrite)
	require.Positive(test, trace.Transport.StreamDelivery.TerminalFlushedAt)
	require.Equal(test, "upstream", trace.Transport.StreamDelivery.UsageSource)
}

func TestResponsesTerminalFlushSurvivesLaterCancellation(t *testing.T) {
	request := transportTestContext()
	beginUpstreamTrace(request.Request.Context(), &auth.Account{DBID: 17}, "", false)
	observer := UpstreamTransportObserver(request.Request.Context())
	observer.ResponsesTerminal("response.completed", []byte(`{"response":{"status":"completed","usage":{"output_tokens":7}}}`), false)
	observer.ResponsesTerminalWrite("flushed", nil)
	observer.ResponsesDeliveryFinished(context.Canceled, nil)
	delivery := snapshotUpstreamTrace(request.Request.Context()).Transport.StreamDelivery
	require.Equal(t, "write_flushed", delivery.DownstreamStatus)
	require.Positive(t, delivery.TerminalFlushedAt)
	require.Positive(t, delivery.CancelObservedAt)
	require.False(t, delivery.UsageAfterCancel)
}

func TestResponsesHandlerTerminalDeliveryDoesNotRetry(t *testing.T) {
	for _, scenario := range []struct {
		name             string
		cancelAfterFlush bool
		flushFailure     bool
		wantStatus       string
	}{
		{name: "client closes after terminal", cancelAfterFlush: true, wantStatus: "write_flushed"},
		{name: "terminal transport failure", flushFailure: true, wantStatus: "write_failed"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			handler, calls := newChatStreamTerminalTestHandler(t, []string{
				`{"type":"response.completed","response":{"status":"completed","output":[],"usage":{"input_tokens":11,"output_tokens":7,"total_tokens":18}}}`,
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			recorder := &flushErrorRecorder{ResponseRecorder: httptest.NewRecorder()}
			if scenario.cancelAfterFlush {
				recorder.afterFlush = cancel
			}
			if scenario.flushFailure {
				recorder.flushErr = errors.New("terminal flush failed")
			}
			request, _ := gin.CreateTestContext(recorder)
			request.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-5.5","stream":true,"input":"hello"}`)).WithContext(ctx)
			attachUpstreamTrace(request, handler.store)
			handler.Responses(request)
			require.EqualValues(t, 1, calls.Load(), "delivery outcome must not cause another generation")
			delivery := snapshotUpstreamTrace(request.Request.Context()).Transport.StreamDelivery
			require.NotNil(t, delivery)
			require.Equal(t, "completed", delivery.ResponseStatus)
			require.Equal(t, "upstream", delivery.UsageSource)
			require.Equal(t, scenario.wantStatus, delivery.DownstreamStatus)
			require.Contains(t, recorder.Body.String(), "event: response.completed\ndata: ")
			require.Equal(t, 1, recorder.flushCalls)
			require.Zero(t, handler.store.Accounts()[0].GetActiveRequests())
		})
	}
}

func TestResponsesNonStreamClientReceivesAggregatedJSON(t *testing.T) {
	handler, calls := newChatStreamTerminalTestHandler(t, []string{
		`{"type":"response.output_text.delta","delta":"hello"}`,
		`{"type":"response.completed","response":{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hello"}]}],"usage":{"input_tokens":11,"output_tokens":7,"total_tokens":18}}}`,
	})
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-5.5","stream":false,"input":"hello"}`))
	attachUpstreamTrace(c, handler.store)
	handler.Responses(c)
	require.Equal(t, 200, recorder.Code)
	require.Contains(t, recorder.Header().Get("Content-Type"), "application/json")
	require.True(t, gjson.Valid(recorder.Body.String()))
	require.NotContains(t, recorder.Body.String(), "data: ")
	require.EqualValues(t, 11, gjson.Get(recorder.Body.String(), "usage.input_tokens").Int())
	require.EqualValues(t, 7, gjson.Get(recorder.Body.String(), "usage.output_tokens").Int())
	require.EqualValues(t, 1, calls.Load())
	trace := snapshotUpstreamTrace(c.Request.Context())
	require.NotNil(t, trace.Transport)
	require.Equal(t, gjson.True, gjson.Get(transportDiagnosticJSON(trace.Transport), "outbound_identity.body.stream").Type)
	require.NotNil(t, trace.Transport.StreamDelivery)
	require.Equal(t, "write_accepted", trace.Transport.StreamDelivery.DownstreamStatus)
	require.Zero(t, handler.store.Accounts()[0].GetActiveRequests())
}

func TestResponsesNonStreamCancellationDrainsUsageAndReleasesSlot(t *testing.T) {
	requestCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handler, calls := newChatStreamServeTestHandler(t, func(w http.ResponseWriter) {
		cancel()
		_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":11,\"output_tokens\":7}}}\n\n")
	})
	handler.store.SetSessionSlotBuffer(time.Minute)
	handler.store.SetSessionSlotBufferEnabled(true)
	defer handler.store.SetSessionSlotBufferEnabled(false)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-5.5","stream":false,"input":"hello"}`)).WithContext(requestCtx)
	c.Request.Header.Set("Session-Id", initialTestID(time.Now()))
	attachUpstreamTrace(c, handler.store)
	handler.Responses(c)
	require.EqualValues(t, 1, calls.Load())
	require.Empty(t, recorder.Body.String(), "must not write a success response after cancellation")
	require.Zero(t, handler.store.Accounts()[0].GetActiveRequests(), "canceled request retained an active lease")
	require.Zero(t, handler.store.Accounts()[0].GetOccupiedRequests(), "canceled request created a buffered reservation")
	trace := snapshotUpstreamTrace(c.Request.Context())
	require.NotNil(t, trace.Transport)
	require.NotNil(t, trace.Transport.StreamDelivery)
	require.Equal(t, "completed", trace.Transport.StreamDelivery.ResponseStatus)
	require.Equal(t, "client_canceled", trace.Transport.StreamDelivery.DownstreamStatus)
	require.Equal(t, "not_attempted", trace.Transport.StreamDelivery.TerminalWrite)
	require.Equal(t, "upstream", trace.Transport.StreamDelivery.UsageSource)
}

func TestResponsesDeliverySnapshotAndRetriesStayIsolated(test *testing.T) {
	request := transportTestContext()
	beginUpstreamTrace(request.Request.Context(), &auth.Account{DBID: 17}, "", false)
	observer := UpstreamTransportObserver(request.Request.Context())
	observer.ResponsesTerminal("response.completed", []byte(`{"response":{"status":"completed","usage":{}}}`), false)
	snapshot := snapshotUpstreamTrace(request.Request.Context())
	observer.ResponsesTerminalWrite("accepted", nil)
	observer.ResponsesDeliveryFinished(nil, nil)
	require.Equal(test, "not_attempted", snapshot.Transport.StreamDelivery.TerminalWrite)
	beginUpstreamTrace(request.Request.Context(), &auth.Account{DBID: 18}, "", false)
	observer.ResponsesDeliveryFinished(context.Canceled, nil)
	require.Nil(test, snapshotUpstreamTrace(request.Request.Context()).Transport.StreamDelivery)
}
