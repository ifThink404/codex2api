package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestUpstreamRequestBufferLimitIsTerminalAndRequestScoped(t *testing.T) {
	body := []byte(upstreamRequestBufferLimitBody)
	h := newWindowAuthorizationHandler(t)
	for _, policy := range []database.ContinuousRetryPolicy{
		{},
		{Enabled: true, CatchAll: true},
		{Enabled: true, StatusCodes: []int{507}},
	} {
		general, rate := 0, 0
		require.False(t, continuousRetryHTTPSelected(policy, 507, body))
		require.False(t, h.shouldRetryUpstreamHTTPStatus(507, body, &general, &rate, -1, -1, policy))
		require.Zero(t, general)
		require.Zero(t, rate)
		disposition := h.httpSessionFailureDispositionForPolicy(507, body, false, policy)
		require.True(t, disposition.retainAffinity)
		require.False(t, disposition.retrySameAccount)
		require.False(t, disposition.reportAccount)
		require.False(t, disposition.permanentAccount)
	}
	require.Equal(t, "request_buffer_limit", upstreamErrorKind(507, body, codex429Decision{}))
	require.Equal(t, upstreamRequestBufferLimitLogMessage, usageLogErrorMessage(507, body))
	for _, other := range [][]byte{[]byte("insufficient storage"), []byte(upstreamRequestBufferLimitBody + " token=private"), []byte("<html>" + upstreamRequestBufferLimitBody + "</html>")} {
		require.False(t, isUpstreamRequestBufferLimit(507, other))
		require.Equal(t, "HTTP 507", usageLogErrorMessage(507, other))
	}
	require.False(t, isUpstreamRequestBufferLimit(500, body))
	require.True(t, continuousRetryHTTPSelected(database.ContinuousRetryPolicy{Enabled: true, CatchAll: true}, 507, []byte("other upstream failure")))
}

func TestSIWCHTTP507ReturnsOnceWithOriginalStatus(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := previous
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{Enabled: true, CatchAll: true}
	ApplyRuntimeSettings(settings)
	h, executor, account, _ := siwcTestHandler(t)
	account.SIWCTransport = "http"
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInsufficientStorage)
		_, _ = w.Write([]byte(upstreamRequestBufferLimitBody))
	}))
	defer server.Close()
	executor.endpoint = server.URL
	executor.client = func(string) (*http.Client, error) { return server.Client(), nil }
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-6-astra","stream":true,"input":"hello"}`))
	h.Responses(c)
	require.Equal(t, http.StatusInsufficientStorage, recorder.Code)
	require.Equal(t, "false", recorder.Header().Get("X-Should-Retry"))
	require.EqualValues(t, 1, calls.Load())
	require.Contains(t, recorder.Body.String(), upstreamRequestBufferLimitBody)
	require.Zero(t, account.ActiveRequests)
	detail := currentUpstreamErrorDiagnostic(c)
	require.NotNil(t, detail)
	require.Equal(t, http.StatusInsufficientStorage, detail.diagnostic.HTTPStatus)
	require.Equal(t, upstreamRequestBufferLimitBody, detail.diagnostic.Message)
}
