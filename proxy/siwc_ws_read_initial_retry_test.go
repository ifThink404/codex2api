package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	ws "github.com/coder/websocket"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCReadInitial1011RetriesAtMostOnce(t *testing.T) {
	t.Setenv("CODEX_SIWC_WS_READ_INITIAL_RETRY", "1")
	e, a, m, _ := siwcMultiRuntime(t)
	a.SIWCTransport = "auto"
	// Close 1011 before any event on every single connection.
	m.afterResponse = func(*ws.Conn) {}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			m.ServeHTTP(w, r)
			return
		}
		m.closeBeforeEvents.Store(int64(ws.StatusInternalError))
		m.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	e.endpoint = server.URL

	ctx := ensureTransportTrace(t.Context())
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "persistent 1011")), "", t.Name(), "one")
	require.Nil(t, resp)
	require.Error(t, err)
	require.Equal(t, ws.StatusInternalError, ws.CloseStatus(err))
	require.True(t, TransportReplayBlocked(err), "a failed retry must stay non-replayable")
	require.Len(t, m.snapshot(), 2, "must retry exactly once, never loop")
	require.EqualValues(t, 2, m.handshakes.Load())
	diag := snapshotUpstreamTrace(ctx).Transport
	require.NotNil(t, diag)
	require.True(t, diag.ReplayBlocked)
	require.Equal(t, 1, diag.SIWC.Websocket.ReadInitialRetries)
	require.Equal(t, int(ws.StatusInternalError), diag.SIWC.Websocket.ReadInitialRetryCloseCode)
	require.Equal(t, "retry_read_initial", diag.SIWC.Websocket.FailureStage)
	require.EqualValues(t, 1, e.routing.readInitialRetries.Load())
	require.Zero(t, e.routing.readInitialRecovered.Load())
}

func TestSIWCReadInitialNon1011DoesNotRetry(t *testing.T) {
	e, a, m, _ := siwcMultiRuntime(t)
	a.SIWCTransport = "auto"
	m.closeBeforeEvents.Store(int64(ws.StatusServiceRestart))
	ctx := ensureTransportTrace(t.Context())
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "1012 close")), "", t.Name(), "one")
	require.Nil(t, resp)
	require.Error(t, err)
	require.Equal(t, ws.StatusServiceRestart, ws.CloseStatus(err))
	require.True(t, TransportReplayBlocked(err))
	require.Len(t, m.snapshot(), 1)
	require.Zero(t, e.routing.readInitialRetries.Load())
}

func TestSIWCReadInitial1011DeltaRebuildsFullFrameOnFreshSocket(t *testing.T) {
	t.Setenv("CODEX_SIWC_WS_READ_INITIAL_RETRY", "1")
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	firstID := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "establish a live socket prefix"))
	require.NotEmpty(t, firstID)
	beforeHandshakes := m.handshakes.Load()

	m.closeBeforeEvents.Store(int64(ws.StatusInternalError))
	ctx := ensureTransportTrace(t.Context())
	resp, err := e.execute(ctx, a, []byte(siwcTestBody(firstID, "continue after 1011")), "proxy-a", t.Name(), "session-a")
	require.NoError(t, err)
	require.NotNil(t, resp)
	data, readErr := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, readErr)
	require.Contains(t, string(data), "response.completed")

	seen := m.snapshot()
	require.Len(t, seen, 3)
	require.Equal(t, firstID, gjson.GetBytes(seen[1].Body, "previous_response_id").String(), "first attempt was a live delta")
	require.Empty(t, gjson.GetBytes(seen[2].Body, "previous_response_id").String(), "retry on a fresh socket must not carry a dangling previous_response_id")
	require.Contains(t, string(seen[2].Body), "establish a live socket prefix")
	require.Contains(t, string(seen[2].Body), "continue after 1011")
	require.NotEqual(t, seen[1].Connection, seen[2].Connection)
	require.Equal(t, beforeHandshakes+1, m.handshakes.Load())
	d := snapshotUpstreamTrace(ctx).Transport.SIWC
	require.Equal(t, "ws_full_history_recovery", d.Result)
	require.Equal(t, "read_initial_1011", d.Continuation.Reason)
	require.Equal(t, 1, d.Websocket.ReadInitialRetries)
	require.EqualValues(t, 1, e.routing.readInitialRecovered.Load())
}

func TestRecordUpstreamRequestServiceErrorCapturesWSReadInitial(t *testing.T) {
	h := newServiceErrorTestHandler(t)
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	finish := h.beginServiceErrorAudit(c)
	t.Cleanup(finish)
	c.Request = c.Request.WithContext(ensureTransportTrace(c.Request.Context()))
	account := &auth.Account{DBID: 4183}
	beginUpstreamTrace(c.Request.Context(), account, "", true)
	observer := UpstreamTransportObserver(c.Request.Context())
	observer.update(func(d *UpstreamTransportDiagnostic) {
		d.ErrorSource, d.ErrorStage, d.CloseCode = "upstream_ws", "read_initial", 1011
		d.HandshakeStatus = http.StatusSwitchingProtocols
		d.ReplayBlocked = true
	})
	err := BlockTransportReplay(ws.CloseError{Code: ws.StatusInternalError})
	h.recordUpstreamRequestServiceError(c, err)
	// At-most-once: a second call must not duplicate the row.
	h.recordUpstreamRequestServiceError(c, err)

	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 1)
	event := page.Items[0]
	require.Equal(t, http.StatusInternalServerError, event.StatusCode)
	require.Equal(t, "upstream_delivery_unconfirmed", event.Code)
	require.Equal(t, "upstream_ws:read_initial:1011", event.DiagnosticCause)
	var upstream UpstreamTransportDiagnostic
	require.NoError(t, json.Unmarshal(event.UpstreamInfo, &upstream))
	require.Equal(t, account.ID(), upstream.AccountID)
	require.Equal(t, 1011, upstream.CloseCode)
	require.Equal(t, "upstream_ws", upstream.ErrorSource)
}

func TestUpstreamErrorDiagnosticIncludesAccountAndEgressProxy(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	store := auth.NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	attachUpstreamTrace(c, store)
	account := &auth.Account{DBID: 10139, AccessToken: "secret-access-token-value"}
	beginUpstreamTrace(c.Request.Context(), account, "http://proxy-user:proxy-pass@127.0.0.1:18080", true)
	observer := UpstreamTransportObserver(c.Request.Context())
	observer.update(func(d *UpstreamTransportDiagnostic) {
		d.ErrorSource, d.ErrorStage, d.CloseCode = "upstream_ws", "read_initial", 1011
		d.HandshakeStatus = http.StatusSwitchingProtocols
	})
	captureUpstreamErrorDiagnostic(c, []byte(`{"error":{"message":"received close frame: status = StatusInternalError","code":"internal_error"}}`), 500, "gateway", "request_error")
	state := currentUpstreamErrorDiagnostic(c)
	require.NotNil(t, state)
	require.Equal(t, account.ID(), state.diagnostic.AccountID)
	require.Equal(t, "proxy", state.diagnostic.EgressKind)
	require.Equal(t, 1011, state.diagnostic.CloseCode)
	require.Equal(t, "upstream_ws", state.diagnostic.Source)
	require.Equal(t, "read_initial", state.diagnostic.Stage)
	encoded, err := json.Marshal(state.diagnostic)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "proxy-pass")
	require.NotContains(t, string(encoded), "proxy-user")
	require.NotContains(t, string(encoded), "secret-access-token-value")
	require.False(t, strings.Contains(string(encoded), "18080"))
}

func TestSIWCResponsesReadInitial1011RecordedInServiceErrors(t *testing.T) {
	h, _, a, m := siwcTestHandler(t)
	h.store.SetMaxRetries(0)
	h.store.SetRetryIntervalMS(0)
	a.SIWCTransport = "auto"
	// Close 1011 on both the initial attempt and its single retry so the
	// terminal 500 must be visible in service_error_events.
	m.metadataBeforeEvents.Store(true)
	m.closeBeforeEventsAlways.Store(int64(ws.StatusInternalError))

	router := gin.New()
	router.Use(h.ServiceErrorMiddleware(), h.APIKeyAuthMiddleware())
	router.POST("/v1/responses", h.Responses)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-6-astra","input":"hello","stream":false}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-siwc-test-1")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())

	page := serviceErrorTestPage(t, h)
	var found bool
	for _, event := range page.Items {
		if event.DiagnosticCause == "upstream_ws:read_initial:1011" || event.DiagnosticCause == "upstream_ws:retry_read_initial:1011" {
			found = true
			require.Equal(t, http.StatusInternalServerError, event.StatusCode)
			require.Equal(t, "upstream_delivery_unconfirmed", event.Code)
			var upstream UpstreamTransportDiagnostic
			require.NoError(t, json.Unmarshal(event.UpstreamInfo, &upstream))
			require.Equal(t, a.ID(), upstream.AccountID)
			require.Equal(t, 1011, upstream.CloseCode)
		}
	}
	require.True(t, found, "terminal WS read_initial 1011 must appear in service_error_events")
}
