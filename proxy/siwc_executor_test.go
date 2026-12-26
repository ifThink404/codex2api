package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type siwcMockRequest struct {
	Transport  string
	Connection int64
	Body       []byte
	Header     http.Header
}
type siwcMock struct {
	mu                   sync.Mutex
	requests             []siwcMockRequest
	recordLimit          int // optional bound for load tests; configure before requests
	connection           atomic.Int64
	responses            atomic.Int64
	rejectPrevious       atomic.Bool
	rejectAgedConnection atomic.Int64
	rejectWithoutCode    atomic.Bool
	metadataBeforeEvents atomic.Bool
	closeBeforeEvents       atomic.Int64
	closeBeforeEventsAlways atomic.Int64
	closeAfterCreated    atomic.Int64
	emptyTerminalOutput  atomic.Bool
	handshakes           atomic.Int64
	handshakeStatus      atomic.Int64
	output               json.RawMessage
	additionalEvents     [][]byte
	responseHeaders      http.Header
	preamble             []byte
	transformEvent       func([]byte) []byte
	validateToolRole     bool
	afterResponse        func(*ws.Conn)
}

func (m *siwcMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for key, values := range m.responseHeaders {
		w.Header()[key] = append([]string(nil), values...)
	}
	if r.Method == http.MethodGet {
		m.handshakes.Add(1)
		if status := int(m.handshakeStatus.Load()); status != 0 {
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"error":{"code":"not_eligible","message":"not eligible"}}`)
			return
		}
		conn, err := ws.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		conn.SetReadLimit(32 << 20)
		id := m.connection.Add(1)
		for {
			_, body, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			m.record("ws", id, body, r.Header)
			if m.rejectAgedConnection.Load() == id {
				_ = conn.Write(r.Context(), ws.MessageText, []byte(`{"type":"error","status":400,"error":{"code":"websocket_connection_limit_reached","type":"invalid_request_error","message":"Responses websocket connection limit reached (60 minutes). Create a new websocket connection to continue."}}`))
				continue
			}
			if failure := m.toolRoleError(body); failure != nil {
				_ = conn.Write(r.Context(), ws.MessageText, failure)
				continue
			}
			if len(m.preamble) > 0 {
				_ = conn.Write(r.Context(), ws.MessageText, m.preamble)
			}
			if m.metadataBeforeEvents.Load() {
				_ = conn.Write(r.Context(), ws.MessageText, []byte(`{"type":"codex.response.metadata","headers":{}}`))
			}
			if code := m.closeBeforeEvents.Swap(0); code != 0 {
				_ = conn.Close(ws.StatusCode(code), "")
				return
			}
			if code := m.closeBeforeEventsAlways.Load(); code != 0 {
				_ = conn.Close(ws.StatusCode(code), "")
				return
			}
			if gjson.GetBytes(body, "previous_response_id").Exists() && m.rejectPrevious.CompareAndSwap(true, false) {
				if m.rejectWithoutCode.Load() {
					_ = conn.Write(r.Context(), ws.MessageText, []byte("{\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"Invalid `previous_response_id`.\"}}"))
					_ = conn.Close(ws.StatusNormalClosure, "")
					return
				}
				_ = conn.Write(r.Context(), ws.MessageText, []byte(`{"type":"error","error":{"code":"previous_response_not_found","message":"previous_response_not_found"}}`))
				continue
			}
			for _, event := range m.events() {
				if conn.Write(r.Context(), ws.MessageText, event) != nil {
					return
				}
				if code := m.closeAfterCreated.Swap(0); code != 0 {
					_ = conn.Close(ws.StatusCode(code), "")
					return
				}
			}
			if m.afterResponse != nil {
				m.afterResponse(conn)
			}
		}
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	m.record("http", 0, body, r.Header)
	if failure := m.toolRoleError(body); failure != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write(failure)
		return
	}
	for key, values := range m.responseHeaders {
		w.Header()[key] = append([]string(nil), values...)
	}
	w.Header().Set("Content-Type", "text/event-stream")
	if len(m.preamble) > 0 {
		_, _ = w.Write(siwcSSEFrame(gjson.GetBytes(m.preamble, "type").String(), m.preamble))
		w.(http.Flusher).Flush()
	}
	for _, event := range m.events() {
		_, _ = w.Write(siwcSSEFrame(gjson.GetBytes(event, "type").String(), event))
		w.(http.Flusher).Flush()
	}
}

// Model the documented additional_tools schema at the upstream boundary.
func (m *siwcMock) toolRoleError(body []byte) []byte {
	if m.validateToolRole {
		for i, item := range gjson.GetBytes(body, "input").Array() {
			if item.Get("type").String() == "additional_tools" && item.Get("role").String() != "developer" {
				return []byte(fmt.Sprintf(`{"type":"error","error":{"type":"invalid_request_error","code":"missing_required_parameter","message":"Missing required parameter: 'input[%d].role'."}}`, i))
			}
		}
	}
	return nil
}
func (m *siwcMock) record(transport string, id int64, body []byte, h http.Header) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.recordLimit > 0 && len(m.requests) >= m.recordLimit {
		return
	}
	m.requests = append(m.requests, siwcMockRequest{transport, id, bytes.Clone(body), h.Clone()})
}
func (m *siwcMock) snapshot() []siwcMockRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]siwcMockRequest(nil), m.requests...)
}
func (m *siwcMock) events() [][]byte {
	id := fmt.Sprintf("resp_siwc_%d", m.responses.Add(1))
	m.mu.Lock()
	output := bytes.Clone(m.output)
	m.mu.Unlock()
	if len(output) == 0 {
		output = []byte(`[{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]`)
	}
	events := [][]byte{[]byte(fmt.Sprintf(`{"type":"response.created","response":{"id":%q,"status":"in_progress"}}`, id))}
	events = append(events, m.additionalEvents...)
	events = append(events, []byte(`{"type":"response.output_text.delta","delta":"ok"}`))
	if m.emptyTerminalOutput.Load() {
		for i, item := range gjson.ParseBytes(output).Array() {
			events = append(events, []byte(fmt.Sprintf(`{"type":"response.output_item.done","output_index":%d,"item":%s}`, i, item.Raw)))
		}
		output = []byte(`[]`)
	}
	events = append(events, []byte(fmt.Sprintf(`{"type":"response.completed","response":{"id":%q,"object":"response","model":"gpt-6-astra","status":"completed","metadata":{"account_id":"private-account"},"output":%s,"usage":{"input_tokens":20,"output_tokens":3,"input_tokens_details":{"cached_tokens":12}}}}`, id, output)))
	if m.transformEvent != nil {
		for i := range events {
			events[i] = m.transformEvent(events[i])
		}
	}
	return events
}
func siwcTestRuntime(t testing.TB) (*siwcExecutor, *auth.Account, *siwcMock) {
	t.Helper()
	m := &siwcMock{}
	server := httptest.NewServer(m)
	e := newSIWCExecutor(nil)
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return server.Client(), nil }
	e.credentials = func(_ context.Context, a *auth.Account, _ string) (*auth.SIWCCredentials, int64, error) {
		return &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_test", Subject: fmt.Sprint(a.ID()), AccessToken: "mock-token", Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}, 1, nil
	}
	a := &auth.Account{DBID: 91871, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, SIWCRegistrationID: "mock-registration", SIWCTransport: "ws", Models: []string{"gpt-6-astra"}, SIWCAccessToken: "mock-token", SIWCExpiresAt: time.Now().Add(time.Hour), Status: auth.StatusReady}
	t.Cleanup(func() { e.close(); server.Close() })
	return e, a, m
}
func siwcTestCall(t *testing.T, e *siwcExecutor, a *auth.Account, owner, body string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := e.execute(ctx, a, []byte(body), "proxy-a", owner, "session-a")
	require.NoError(t, err)
	require.Equal(t, 200, resp.StatusCode)
	defer resp.Body.Close()
	var id string
	err = ReadSSEStreamWithEvent(resp.Body, func(_ string, b []byte) bool {
		if gjson.GetBytes(b, "type").String() == "response.completed" {
			id = gjson.GetBytes(b, "response.id").String()
			require.False(t, gjson.GetBytes(b, "response.metadata.account_id").Exists())
			require.EqualValues(t, 12, gjson.GetBytes(b, "response.usage.input_tokens_details.cached_tokens").Int())
		}
		return true
	})
	require.NoError(t, err)
	require.NotEmpty(t, id)
	return id
}
func siwcTestBody(previous, text string) string {
	b, _ := json.Marshal(map[string]any{"model": "gpt-6-astra", "input": []any{map[string]any{"role": "user", "content": text}}, "stream": true})
	if previous == "" {
		return string(b)
	}
	return strings.TrimSuffix(string(b), "}") + fmt.Sprintf(`,"previous_response_id":%q}`, previous)
}

func TestSIWCTransportDeltaAndHTTPTransition(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	owner := t.Name()
	first := siwcTestCall(t, e, a, owner, siwcTestBody("", "first"))
	second := siwcTestCall(t, e, a, owner, siwcTestBody(first, "second"))
	a.SIWCTransport = "http"
	third := siwcTestCall(t, e, a, owner, siwcTestBody(second, "third"))
	a.SIWCTransport = "ws"
	siwcTestCall(t, e, a, owner, siwcTestBody(third, "fourth"))
	seen := m.snapshot()
	require.Len(t, seen, 4)
	require.Equal(t, "ws", seen[0].Transport)
	require.Equal(t, seen[0].Connection, seen[1].Connection)
	require.Equal(t, first, gjson.GetBytes(seen[1].Body, "previous_response_id").String())
	require.Len(t, gjson.GetBytes(seen[1].Body, "input").Array(), 1)
	require.Equal(t, "http", seen[2].Transport)
	require.False(t, gjson.GetBytes(seen[2].Body, "previous_response_id").Exists())
	require.Len(t, gjson.GetBytes(seen[2].Body, "input").Array(), 5)
	require.Equal(t, "ws", seen[3].Transport)
	require.Equal(t, seen[0].Connection, seen[3].Connection)
	require.Equal(t, second, gjson.GetBytes(seen[3].Body, "previous_response_id").String())
	require.Len(t, gjson.GetBytes(seen[3].Body, "input").Array(), 3)
	for _, r := range seen {
		require.Equal(t, "Bearer mock-token", r.Header.Get("Authorization"))
		require.Empty(t, r.Header.Get("X-Openai-Chatpass-Test"))
		require.Empty(t, r.Header.Get("ChatGPT-Account-ID"))
		require.NotContains(t, string(r.Body), siwcHistoryMetadataType)
	}
}

func TestSIWCAutoMeasuresDeltaAndRetainsLargeHTTPHistory(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	owner := t.Name()
	a.SIWCTransport = "ws"
	e.maxPayload = 1024
	first := siwcTestCall(t, e, a, owner, siwcTestBody("", strings.Repeat("p", 2000)))
	a.SIWCTransport = "auto"
	second := siwcTestCall(t, e, a, owner, siwcTestBody(first, "small"))
	third := siwcTestCall(t, e, a, owner, siwcTestBody(second, strings.Repeat("q", 2000)))
	siwcTestCall(t, e, a, owner, siwcTestBody(third, "small again"))
	// A compacted/new full history no longer needs the pending large input.
	fifth := siwcTestCall(t, e, a, owner, siwcTestBody("", "compacted summary"))
	siwcTestCall(t, e, a, owner, siwcTestBody(fifth, "follow up"))
	seen := m.snapshot()
	require.Len(t, seen, 6)
	require.Equal(t, "ws", seen[1].Transport)
	require.Equal(t, first, gjson.GetBytes(seen[1].Body, "previous_response_id").String())
	require.Less(t, len(seen[1].Body), e.maxPayload)
	require.Len(t, gjson.GetBytes(seen[1].Body, "input").Array(), 1)
	require.Equal(t, "http", seen[2].Transport)
	require.Len(t, gjson.GetBytes(seen[2].Body, "input").Array(), 5)
	require.Contains(t, string(seen[2].Body), strings.Repeat("p", 2000))
	require.Contains(t, string(seen[2].Body), strings.Repeat("q", 2000))
	require.Equal(t, "http", seen[3].Transport)
	require.Len(t, gjson.GetBytes(seen[3].Body, "input").Array(), 7)
	require.Contains(t, string(seen[3].Body), strings.Repeat("q", 2000))
	require.False(t, gjson.GetBytes(seen[3].Body, "previous_response_id").Exists())
	require.Equal(t, "http", seen[4].Transport, "compaction cannot reset HTTP affinity")
	require.False(t, gjson.GetBytes(seen[4].Body, "previous_response_id").Exists())
	require.Equal(t, "http", seen[5].Transport)
	require.False(t, gjson.GetBytes(seen[5].Body, "previous_response_id").Exists())
	require.Len(t, gjson.GetBytes(seen[5].Body, "input").Array(), 3)
}

func TestSIWCTransportRecoveryAndIsolation(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	owner := t.Name()
	first := siwcTestCall(t, e, a, owner, siwcTestBody("", "hello"))
	m.rejectPrevious.Store(true)
	second := siwcTestCall(t, e, a, owner, siwcTestBody(first, "follow-up"))
	seen := m.snapshot()
	require.Len(t, seen, 3)
	require.False(t, gjson.GetBytes(seen[2].Body, "previous_response_id").Exists())
	require.Len(t, gjson.GetBytes(seen[2].Body, "input").Array(), 3)
	siwcTestCall(t, e, a, "other-owner", siwcTestBody(second, "new caller task"))
	seen = m.snapshot()
	require.Len(t, seen, 4)
	require.NotContains(t, string(seen[3].Body), "previous_response_id")
	require.NotContains(t, string(seen[3].Body), "hello")
	require.NotContains(t, string(seen[3].Body), "follow-up")
	require.NotContains(t, string(seen[3].Body), missingSessionHistoryNotice)
	require.Contains(t, string(seen[3].Body), "new caller task")
	require.NotEqual(t, seen[2].Connection, seen[3].Connection)
	b := &auth.Account{DBID: a.ID() + 1, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, SIWCRegistrationID: "another-registration", SIWCTransport: "ws", Models: []string{"gpt-6-astra"}, SIWCAccessToken: "mock-other", SIWCExpiresAt: time.Now().Add(time.Hour), Status: auth.StatusReady}
	siwcTestCall(t, e, b, owner, siwcTestBody(second, "switch"))
	seen = m.snapshot()
	require.Len(t, seen, 5)
	require.NotEqual(t, seen[0].Connection, seen[4].Connection)
	require.False(t, gjson.GetBytes(seen[4].Body, "previous_response_id").Exists())
	require.Len(t, gjson.GetBytes(seen[4].Body, "input").Array(), 5)
	require.Contains(t, string(seen[4].Body), "hello")
	require.Contains(t, string(seen[4].Body), "follow-up")
}

func TestSIWCTransportHandshakeFailuresAreNotHiddenByFallback(t *testing.T) {
	for _, status := range []int{401, 403, 429, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = "auto"
			m.handshakeStatus.Store(int64(status))
			resp, err := e.execute(context.Background(), a, []byte(siwcTestBody("", "hello")), "", t.Name(), "session")
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, status, resp.StatusCode)
			require.Equal(t, "3", resp.Header.Get("Retry-After"))
			data, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Contains(t, string(data), "not_eligible")
			require.Empty(t, m.snapshot())
			require.Empty(t, e.connections)

			m.handshakeStatus.Store(0)
			siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "new session"))
			seen := m.snapshot()
			require.Len(t, seen, 1)
			require.Equal(t, "ws", seen[0].Transport)
		})
	}
}

func TestSIWCNonstreamReturnsRealCompletedResponse(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	ctx := context.WithValue(context.Background(), siwcBindingKey{}, &siwcRequestBinding{executor: e, owner: t.Name(), session: "session"})
	resp, err := ExecuteSIWCRequest(ctx, a, []byte(`{"model":"gpt-6-astra","input":"hello","stream":false}`), "")
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	require.Equal(t, "completed", gjson.GetBytes(b, "status").String())
	require.Equal(t, "ok", gjson.GetBytes(b, "output.0.content.0.text").String())
	require.False(t, gjson.GetBytes(b, "metadata.account_id").Exists())
}

func TestSIWCTransportSettingIsIndependentOfNativeCodexSwitch(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	for _, nativeWS := range []bool{false, true} {
		settings := old
		settings.CodexForceWebsocket = nativeWS
		ApplyRuntimeSettings(settings)
		for _, mode := range []string{"", "auto", "http"} {
			t.Run(fmt.Sprintf("nativeWS_%t/mode_%s", nativeWS, mode), func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				a.SIWCTransport = mode
				if mode == "http" {
					m.handshakeStatus.Store(503)
				}
				resp, err := e.execute(context.Background(), a, []byte(siwcTestBody("", "hello")), "", t.Name(), "session")
				require.NoError(t, err)
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.Contains(t, string(body), "response.completed")
				info := SIWCResponseDiagnostic(resp)
				require.NotNil(t, info)
				if mode == "http" {
					require.Zero(t, m.handshakes.Load())
					require.Equal(t, "http", m.snapshot()[0].Transport)
					require.Equal(t, "http", info.Transport)
					require.Equal(t, 200, info.HTTPStatus)
				} else {
					require.EqualValues(t, 1, m.handshakes.Load())
					require.Equal(t, "ws", m.snapshot()[0].Transport)
					require.Equal(t, "websocket", info.Transport)
					require.Equal(t, 101, info.HTTPStatus)
				}
			})
		}
	}
}

func TestSIWCManualHTTPTestPreservesInferenceWebsocket(t *testing.T) {
	for _, mode := range []string{"auto", "ws", "http"} {
		t.Run(mode, func(t *testing.T) {
			e, a, mock := siwcTestRuntime(t)
			a.SIWCTransport = mode
			first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "before test"))
			ctx := context.WithValue(auth.WithSIWCManualTest(t.Context()), siwcAccountTestKey{}, true)
			resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "manual test")), "proxy-a", t.Name()+"-test", "test-only")
			require.NoError(t, err)
			data, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Contains(t, string(data), "response.completed")
			require.Equal(t, "http", SIWCResponseDiagnostic(resp).Transport)
			require.Equal(t, mode, a.SIWCTransport)
			siwcTestCall(t, e, a, t.Name(), siwcTestBody(first, "after test"))
			seen := mock.snapshot()
			require.Len(t, seen, 3)
			require.Equal(t, "http", seen[1].Transport)
			if mode != "http" {
				require.Equal(t, "ws", seen[0].Transport)
				require.Equal(t, "ws", seen[2].Transport)
				require.Equal(t, seen[0].Connection, seen[2].Connection, "test cannot displace the live inference connection")
				require.Equal(t, first, gjson.GetBytes(seen[2].Body, "previous_response_id").String())
			}
		})
	}
}

func TestSIWCManualHTTPTestKeepsStructuredRejection(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	mock.closeBeforeEvents.Store(int64(ws.StatusInternalError))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			mock.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":{"code":"policy_rejected","message":"account requires reauthorization"}}`)
	}))
	t.Cleanup(server.Close)
	e.endpoint = server.URL
	ctx := context.WithValue(auth.WithSIWCManualTest(t.Context()), siwcAccountTestKey{}, true)
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "test")), "", t.Name(), "test-only")
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Equal(t, "policy_rejected", gjson.GetBytes(data, "error.code").String())
	require.Contains(t, string(data), "account requires reauthorization")
	require.Zero(t, mock.handshakes.Load(), "manual HTTP test must never enter the failing WS path")
}

func TestSIWCWebsocketMetadataCloseIsFailureAndIsNotReplayed(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		conn, err := ws.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_, _, err = conn.Read(r.Context())
		if err != nil {
			return
		}
		_ = conn.Write(r.Context(), ws.MessageText, []byte(`{"type":"codex.response.metadata","headers":{}}`))
		_ = conn.Close(ws.StatusInternalError, "")
	}))
	defer server.Close()
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return server.Client(), nil }
	resp, err := e.execute(context.Background(), a, []byte(siwcTestBody("", "hello")), "", t.Name(), "session")
	require.Error(t, err)
	require.Nil(t, resp)
	info := SIWCErrorDiagnostic(err)
	require.NotNil(t, info)
	require.Equal(t, "websocket", info.Transport)
	require.Equal(t, 101, info.HTTPStatus)
	require.Equal(t, ws.StatusInternalError, ws.CloseStatus(err))
	require.EqualValues(t, 1, calls.Load())
}
