package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func siwcEdgeTestHeaders() http.Header {
	return http.Header{
		"Server":              {"CloudFlare"},
		"Cf-Ray":              {"fixture-ray-SIN"},
		"X-Openai-Proxy-Wasm": {" v0.1 "},
		"Content-Type":        {"text/plain; charset=utf-8"},
		"Content-Length":      {"0"},
	}
}

func TestSIWCEdgeWASMUpgradeClassification(t *testing.T) {
	newResponse := func() *http.Response {
		r := httptest.NewRequest(http.MethodGet, siwcResponsesURL, nil)
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
		return &http.Response{Request: r, StatusCode: http.StatusForbidden, Header: siwcEdgeTestHeaders(), Body: http.NoBody}
	}
	resp := newResponse()
	resp.Header.Set("X-OpenAI-Proxy-Wasm", " V0.1 ")
	resp.Header.Set("Trailer", " ")
	resp.Header.Set("Referrer-Policy", "no-referrer")
	resp.Header.Set("Content-Security-Policy", "default-src 'none'")
	require.True(t, siwcEdgeWASMUpgradeRejected(resp, siwcResponsesURL))
	require.Empty(t, accountNeutralFailure(resp.StatusCode, nil, resp, ""), "only the dial can attest the scope")
	require.False(t, siwcEdgeWASMUpgradeRejected(resp, siwcResponsesURL+"-other"))
	for name, modify := range map[string]func(*http.Response){
		"HTTP POST":                func(r *http.Response) { r.Request.Method = http.MethodPost },
		"missing request":          func(r *http.Response) { r.Request = nil },
		"missing upgrade":          func(r *http.Response) { r.Request.Header.Del("Upgrade") },
		"missing connection":       func(r *http.Response) { r.Request.Header.Del("Connection") },
		"other status":             func(r *http.Response) { r.StatusCode = http.StatusTooManyRequests },
		"ray only":                 func(r *http.Response) { r.Header.Del("X-OpenAI-Proxy-Wasm") },
		"other version":            func(r *http.Response) { r.Header.Set("X-OpenAI-Proxy-Wasm", "v0.10") },
		"duplicate version":        func(r *http.Response) { r.Header.Add("X-OpenAI-Proxy-Wasm", "v0.1") },
		"missing ray":              func(r *http.Response) { r.Header.Del("Cf-Ray") },
		"other server":             func(r *http.Response) { r.Header.Set("Server", "fixture") },
		"JSON media type":          func(r *http.Response) { r.Header.Set("Content-Type", "application/problem+json") },
		"missing length":           func(r *http.Response) { r.Header.Del("Content-Length") },
		"duplicate length":         func(r *http.Response) { r.Header.Add("Content-Length", "3") },
		"nonzero length":           func(r *http.Response) { r.ContentLength = 1 },
		"decoded":                  func(r *http.Response) { r.Uncompressed = true },
		"parsed transfer encoding": func(r *http.Response) { r.TransferEncoding = []string{"chunked"} },
		"parsed trailer":           func(r *http.Response) { r.Trailer = http.Header{"X-Test": {"value"}} },
	} {
		t.Run(name, func(t *testing.T) {
			r := newResponse()
			modify(r)
			require.False(t, siwcEdgeWASMUpgradeRejected(r, siwcResponsesURL))
		})
	}
	for _, header := range []string{"Transfer-Encoding", "Content-Encoding", "Trailer", "Cf-Mitigated", "WWW-Authenticate",
		"Proxy-Authenticate", "X-OpenAI-Authorization-Error", "X-Error-Json", "Retry-After", "X-Ratelimit-Remaining-Requests",
		"X-Codex-Primary-Reset-After-Seconds", "X-OpenAI-Quota", "X-OpenAI-Error-Code", "X-OpenAI-Challenge",
		"Cf-Chl-Out", "X-OpenAI-Safety-Policy", "X-OpenAI-Response-Json"} {
		t.Run(header, func(t *testing.T) {
			r := newResponse()
			r.Header.Set(header, "0")
			require.False(t, siwcEdgeWASMUpgradeRejected(r, siwcResponsesURL))
		})
	}
	for _, payload := range []string{" ", "Forbidden", siwcQuotaError, `{"error":{"code":"invalid_grant"}}`,
		`{"error":{"code":"content_policy_violation"}}`, `{"error":{"code":"subscription_sharing_user_not_eligible"}}`, strings.Repeat("x", 8192)} {
		r := newResponse()
		source := &siwcServiceObservedBody{Reader: strings.NewReader(payload), closed: make(chan struct{})}
		r.Body = source
		require.False(t, siwcEdgeWASMUpgradeRejected(r, siwcResponsesURL))
		retained, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.Equal(t, payload, string(retained))
		require.NoError(t, r.Body.Close())
		select {
		case <-source.closed:
		default:
			t.Fatal("original response body was not closed")
		}
	}
	resp = newResponse()
	resp.Body = io.NopCloser(iotest.ErrReader(errors.New("incomplete retained body")))
	require.False(t, siwcEdgeWASMUpgradeRejected(resp, siwcResponsesURL))
}

func TestSIWCEdgeWASMUpgradeReturnsForbiddenWithoutInference(t *testing.T) {
	for _, mode := range []string{"auto", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, a, mock, db := siwcMultiRuntime(t)
			a.SIWCTransport = mode
			clock := siwcEdgeTestClock(&e.edgeWSCooldown)
			keyID, err := db.InsertAPIKey(t.Context(), "edge fixture", "test-edge-key")
			require.NoError(t, err)
			rules := []database.APIKeyModelRequestLimit{{ID: "edge_fixture", Model: "gpt-6*", MaxRequests: 2}}
			require.NoError(t, db.UpdateAPIKeyLimits(t.Context(), keyID, database.APIKeyLimits{ModelRequestLimits: rules}))
			var calls, posts, refreshes atomic.Int32
			firstHeaders := make(chan http.Header, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts.Add(1)
				}
				if calls.Add(1) == 1 {
					firstHeaders <- r.Header.Clone()
					for key, values := range siwcEdgeTestHeaders() {
						w.Header()[key] = values
					}
					w.WriteHeader(http.StatusForbidden)
					return
				}
				mock.ServeHTTP(w, r)
			}))
			defer server.Close()
			e.endpoint, e.client = server.URL+"/v1/responses", nil // Exercise the pooled SIWC transport.
			credentials := e.credentials
			e.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
				if rejected != "" {
					refreshes.Add(1)
				}
				return credentials(ctx, a, rejected)
			}
			ctx := withUserAgentAudit(ensureTransportTrace(auth.WithSIWCRegistration(t.Context(), "agent-0")))
			ctx = context.WithValue(ctx, siwcBindingKey{}, &siwcRequestBinding{
				executor: e, owner: t.Name(), session: "session", clientSession: "caller-root",
				clientThread: "caller-child", transportSession: "session", transportScopeKind: "thread",
			})
			quota := &apiKeyModelRequestQuota{db: db, keyID: keyID, rules: rules, requestID: "denied-turn"}
			resp, err := e.execute(context.WithValue(ctx, apiKeyModelRequestContextKey{}, quota), a, []byte(siwcTestBody("", "first")), "", t.Name(), "session")
			require.NoError(t, err)
			require.Equal(t, http.StatusForbidden, resp.StatusCode)
			require.True(t, SIWCResponseDiagnostic(resp).edgeWASMWSRejection)
			require.Empty(t, resp.Header.Get("Cf-Ray"))
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Empty(t, body)
			require.Equal(t, siwcEdgeWASMWSFailure, accountNeutralFailure(resp.StatusCode, body, resp, ""))
			general, rate := 0, 0
			h := &Handler{store: e.store}
			retry, disposition, scope := h.assessUpstreamHTTPFailure(a, resp, body, "gpt-6-astra", &general, &rate, 3, 3, true, database.ContinuousRetryPolicy{})
			require.False(t, retry)
			require.False(t, disposition.reportAccount)
			require.False(t, disposition.permanentAccount)
			require.Equal(t, siwcEdgeWASMWSFailure, scope)
			h.applyCooldownForModel(a, resp.StatusCode, body, resp, "gpt-6-astra")
			require.Empty(t, a.GetCooldownReason())
			require.Zero(t, refreshes.Load())
			require.EqualValues(t, 1, calls.Load())
			require.Zero(t, posts.Load())
			require.Empty(t, mock.snapshot())
			require.False(t, quota.admitted)
			usage, err := db.GetAPIKeyModelRequestUsage(ctx, keyID, rules, time.Now())
			require.NoError(t, err)
			require.Len(t, usage, 1)
			require.Zero(t, usage[0].Used)
			rows, waiting := a.SIWCAgentSnapshots()
			require.Zero(t, waiting)
			for _, row := range rows {
				require.False(t, row.Warmup)
				require.Zero(t, row.Requests5m)
				require.Zero(t, row.Inflight)
			}
			headers := <-firstHeaders
			ua, recorded := upstreamUserAgentAudit(ctx)
			require.True(t, recorded)
			require.NotEmpty(t, ua)
			require.Equal(t, headers.Get("User-Agent"), ua)
			require.NotContains(t, headers, "Accept")
			require.NotContains(t, headers, "Content-Type")
			diag := snapshotUpstreamTrace(ctx).Transport
			require.Equal(t, "fixture-ray-SIN", diag.CFRay)
			require.Equal(t, http.StatusForbidden, diag.HandshakeStatus)
			require.False(t, diag.SIWC.Websocket.PayloadWritten)
			require.Equal(t, headers.Get("X-Client-Request-Id"), diag.OutboundIdentity.HTTP.Headers["X-Client-Request-Id"])
			require.NotEmpty(t, headers.Get("Session-Id"))
			require.NotEqual(t, "caller-root", headers.Get("Session-Id"))
			require.Equal(t, "Bearer at-agent-0", headers.Get("Authorization"))
			require.Empty(t, e.httpAffinity.entries)
			require.Empty(t, e.connections)
			key := siwcEdgeWSKey(a.ID(), "")
			entry, ok := siwcEdgeTestEntry(&e.edgeWSCooldown, key)
			require.True(t, ok)
			require.Equal(t, 1, entry.streak)
			require.Equal(t, clock.now().Add(45*time.Second), entry.until)

			quota = &apiKeyModelRequestQuota{db: db, keyID: keyID, rules: rules, requestID: "next-turn"}
			resp, err = e.execute(context.WithValue(ctx, apiKeyModelRequestContextKey{}, quota), a, []byte(siwcTestBody("", "new turn")), "", t.Name(), "session")
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			_, err = io.Copy(io.Discard, resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			seen := mock.snapshot()
			require.Len(t, seen, 1)
			next := snapshotUpstreamTrace(ctx).Transport.SIWC
			require.Empty(t, next.Fallback)
			require.Empty(t, e.httpAffinity.entries)
			require.Equal(t, headers.Get("Authorization"), seen[0].Header.Get("Authorization"))
			require.Equal(t, headers.Get("Session-Id"), seen[0].Header.Get("Session-Id"))
			require.Equal(t, headers.Get("Thread-Id"), seen[0].Header.Get("Thread-Id"))
			require.NotEqual(t, headers.Get("X-Client-Request-Id"), seen[0].Header.Get("X-Client-Request-Id"))
			require.EqualValues(t, 2, calls.Load())
			if mode == "ws" {
				require.Equal(t, "ws", seen[0].Transport)
				require.Zero(t, posts.Load())
				require.Zero(t, e.routing.snapshot().EdgeWSCooldownHTTP)
			} else {
				require.Equal(t, "http", seen[0].Transport)
				require.Equal(t, "http", next.Transport)
				require.Equal(t, "edge_ws_cooldown_http", next.TransportDecision)
				require.Equal(t, next.TransportDecision, next.Continuation.Reason)
				require.EqualValues(t, 1, posts.Load())
				require.EqualValues(t, 1, e.routing.snapshot().EdgeWSCooldownHTTP)
				require.Empty(t, e.connections)
			}
			usage, err = db.GetAPIKeyModelRequestUsage(ctx, keyID, rules, time.Now())
			require.NoError(t, err)
			require.EqualValues(t, 1, usage[0].Used)
			rows, _ = a.SIWCAgentSnapshots()
			for _, row := range rows {
				if row.ID == "agent-0" {
					require.Equal(t, 1, row.Requests5m)
					require.Equal(t, 1, row.Successes5m)
				} else {
					require.Zero(t, row.Requests5m)
				}
				require.Zero(t, row.Inflight)
			}
			if mode == "auto" {
				clock.advance(45*time.Second + time.Millisecond)
				quota = &apiKeyModelRequestQuota{db: db, keyID: keyID, rules: rules, requestID: "probe-turn"}
				resp, err = e.execute(context.WithValue(ctx, apiKeyModelRequestContextKey{}, quota), a, []byte(siwcTestBody("", "probe turn")), "", t.Name(), "session")
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, resp.StatusCode)
				_, err = io.Copy(io.Discard, resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				seen = mock.snapshot()
				require.Len(t, seen, 2)
				require.Equal(t, "ws", seen[1].Transport)
				require.Equal(t, headers.Get("Session-Id"), seen[1].Header.Get("Session-Id"))
				require.Equal(t, headers.Get("Authorization"), seen[1].Header.Get("Authorization"))
				require.Equal(t, http.StatusSwitchingProtocols, snapshotUpstreamTrace(ctx).Transport.HandshakeStatus)
				require.EqualValues(t, 3, calls.Load())
				require.EqualValues(t, 1, posts.Load())
				usage, err = db.GetAPIKeyModelRequestUsage(ctx, keyID, rules, time.Now())
				require.NoError(t, err)
				require.EqualValues(t, 2, usage[0].Used)
			}
			_, present := siwcEdgeTestEntry(&e.edgeWSCooldown, key)
			require.Equal(t, mode == "ws", present, "only the matching recovery Upgrade clears the denial")
			require.Empty(t, e.httpAffinity.entries)
			require.Zero(t, refreshes.Load())
		})
	}
}

func TestSIWCEdgeCooldownBillsOnlyCompletedTurns(t *testing.T) {
	h, executor, account, upstream := siwcTestHandler(t)
	h.store.SetMaxRetries(0) // This case exercises independent requests during cooldown.
	account.SIWCTransport = "auto"
	clock := siwcEdgeTestClock(&executor.edgeWSCooldown)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			for key, values := range siwcEdgeTestHeaders() {
				w.Header()[key] = values
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		upstream.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	executor.endpoint, executor.client = server.URL+"/v1/responses", nil
	turn := func() int { return invokeSIWCPrivacyEndpoint(t, h, "/v1/responses", true).Code }
	require.Equal(t, http.StatusForbidden, turn())
	require.Empty(t, upstream.snapshot())
	require.Equal(t, http.StatusOK, turn())
	clock.advance(45 * time.Second)
	require.Equal(t, http.StatusOK, turn())
	seen := upstream.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, "http", seen[0].Transport)
	require.Equal(t, "ws", seen[1].Transport)
	require.EqualValues(t, 3, calls.Load())
	h.db.FlushUsageLogs()
	rows, err := h.db.ListRecentUsageLogs(t.Context(), 10)
	require.NoError(t, err)
	var billed int
	for _, row := range rows {
		if row.StatusCode == http.StatusOK {
			billed++
			require.Equal(t, 20, row.InputTokens)
			require.Equal(t, 3, row.OutputTokens)
			require.Equal(t, 12, row.CachedTokens)
		} else {
			require.Equal(t, http.StatusForbidden, row.StatusCode)
			require.Zero(t, row.InputTokens)
			require.Zero(t, row.OutputTokens)
		}
	}
	require.Equal(t, 2, billed)
}

func TestSIWCWireRequestIDAuditAcrossRedialsAndSocketReuse(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	var attempts atomic.Int32
	headers := make(chan http.Header, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Clone()
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		mock.ServeHTTP(w, r)
	}))
	defer server.Close()
	e.endpoint = server.URL + "/v1/responses"
	ctx := withUserAgentAudit(ensureTransportTrace(t.Context()))
	first, _ := siwcAffinityCall(t, ctx, e, a, t.Name(), "session", siwcTestBody("", "first"))
	failed, successful := <-headers, <-headers
	getID := func(h http.Header) string {
		require.NotContains(t, h, "Content-Type")
		require.NotContains(t, h, "Accept")
		return requireSIWCWireUUID(t, h.Get("X-Client-Request-Id"), 4)
	}
	id1, id2 := getID(failed), getID(successful)
	require.NotEqual(t, id1, id2)
	root := successful.Get("Session-Id")
	require.Equal(t, root, failed.Get("Session-Id"))
	require.Equal(t, id2, snapshotUpstreamTrace(ctx).Transport.OutboundIdentity.HTTP.Headers["X-Client-Request-Id"])
	resetUpstreamUserAgentAudit(ctx)
	second, _ := siwcAffinityCall(t, ctx, e, a, t.Name(), "session", siwcTestBody(first, "reuse"))
	require.EqualValues(t, 2, attempts.Load())
	ua, recorded := upstreamUserAgentAudit(ctx)
	require.True(t, recorded)
	require.Equal(t, successful.Get("User-Agent"), ua)
	require.Equal(t, id2, snapshotUpstreamTrace(ctx).Transport.OutboundIdentity.HTTP.Headers["X-Client-Request-Id"])
	mock.rejectPrevious.Store(true)
	_, diag := siwcAffinityCall(t, ctx, e, a, t.Name(), "session", siwcTestBody(second, "recover previous"))
	require.Equal(t, "ws_full_history_recovery", diag.Result)
	recovery := <-headers
	id3 := getID(recovery)
	require.NotContains(t, []string{id1, id2}, id3)
	require.Equal(t, root, recovery.Get("Session-Id"))
	require.Equal(t, id3, snapshotUpstreamTrace(ctx).Transport.OutboundIdentity.HTTP.Headers["X-Client-Request-Id"])
	// The reused-socket audit must only retain the header identity it needs.
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range e.connections {
		require.NotNil(t, p.handshakeIdentity)
		require.NotContains(t, p.handshakeIdentity.Headers, "Authorization")
	}
}

func TestSIWCEdgeWASMRecoveryDialPreservesDenial(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 2 {
			for key, values := range siwcEdgeTestHeaders() {
				w.Header()[key] = values
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mock.ServeHTTP(w, r)
	}))
	defer server.Close()
	e.endpoint = server.URL + "/v1/responses"
	ctx := withUserAgentAudit(ensureTransportTrace(t.Context()))
	first, _ := siwcAffinityCall(t, ctx, e, a, t.Name(), "session", siwcTestBody("", "only history"))
	mock.rejectPrevious.Store(true)
	resp, err := e.execute(ctx, a, []byte(siwcTestBody(first, "follow up")), "proxy-a", t.Name(), "session")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.True(t, SIWCResponseDiagnostic(resp).edgeWASMWSRejection)
	require.Nil(t, SIWCResponseDiagnostic(resp).recovery, "the first model frame was already written")
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Empty(t, body)
	require.EqualValues(t, 2, attempts.Load())
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, "ws", seen[1].Transport)
	require.Contains(t, string(seen[1].Body), "previous_response_id")
	require.Equal(t, "recovery_handshake", snapshotUpstreamTrace(ctx).Transport.SIWC.Websocket.FailureStage)
	_, next := siwcAffinityCall(t, ctx, e, a, t.Name(), "independent-session", siwcTestBody("", "after recovery denial"))
	require.Equal(t, "http", next.Transport)
	require.Equal(t, "edge_ws_cooldown_http", next.TransportDecision)
	require.Empty(t, next.Fallback)
	require.EqualValues(t, 3, attempts.Load())
}
