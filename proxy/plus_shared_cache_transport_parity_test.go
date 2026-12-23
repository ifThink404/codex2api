package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type plusParityResult struct {
	responseID string
	transport  string
	sessionID  string
	threadID   string
	promptKey  string
	diag       *siwcContinuationDiagnostic
	diagJSON   string
}

func setupPlusParityHandler(t *testing.T, transport string) (*Handler, *siwcExecutor, *auth.Account, *auth.Account, *siwcMock) {
	t.Helper()
	setupPlusSharedCacheTest(t, true)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCUnknownSessionEnabled = true
		s.SIWCUnknownSessionRounds = 50
		return s
	})
	h, e, a1, mock := siwcTestHandler(t)
	e.store = h.store
	e.nextUnknownSession = h.db.NextSIWCConvergedSession
	_, err := h.db.InsertAPIKey(t.Context(), "siwc-test-8", "sk-siwc-test-8")
	require.NoError(t, err)
	h.store.SetGroupName(5, "Plus")
	a1.SIWCTransport = transport
	a1.Models = []string{"gpt-6-astra", "gpt-6-sol"}
	a2 := newPlusTestAccount(a1.ID()+1, transport)
	h.store.AddAccount(a2)
	require.True(t, h.store.ApplyAccountGroups(a1.ID(), []int64{5}))
	require.True(t, h.store.ApplyAccountGroups(a2.ID(), []int64{5}))
	return h, e, a1, a2, mock
}

func invokePlusParityRequest(t *testing.T, h *Handler, mock *siwcMock, account *auth.Account, keyID int64, supplementedHTTP bool, headers map[string]string, body string) plusParityResult {
	t.Helper()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
	c.Set(contextAPIKeyID, keyID)
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: keyID, Limits: database.APIKeyLimits{SupplementedSessionHTTP: supplementedHTTP}})
	for k, v := range headers {
		c.Request.Header.Set(k, v)
	}
	attachUpstreamTrace(c, h.store)
	raw := []byte(body)
	h.resolveRequestSessionIdentityForContext(c, raw)
	ctx := WithPayloadRuleIdentity(c.Request.Context(), h.payloadRuleIdentity(c).WithSelectedAccount(account, h.store))
	ctx = ensureTransportTrace(ctx)
	resp, err := ExecuteSIWCRequest(ctx, account, raw, "")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var id string
	require.NoError(t, ReadSSEStream(bytes.NewReader(data), func(event []byte) bool {
		if gjson.GetBytes(event, "type").String() == "response.completed" {
			id = gjson.GetBytes(event, "response.id").String()
		}
		return true
	}))
	require.NotEmpty(t, id)

	seen := mock.snapshot()
	last := seen[len(seen)-1]

	trace := snapshotUpstreamTrace(ctx).Transport
	require.NotNil(t, trace)
	require.NotNil(t, trace.SIWC)
	usage := &database.UsageLogInput{AccountID: account.ID()}
	snapshotUpstreamTrace(ctx).apply(usage)
	return plusParityResult{
		responseID: id,
		transport:  last.Transport,
		sessionID:  last.Header.Get("Session-Id"),
		threadID:   last.Header.Get("Thread-Id"),
		promptKey:  gjson.GetBytes(last.Body, "prompt_cache_key").String(),
		diag:       trace.SIWC,
		diagJSON:   usage.UpstreamDiagnostics,
	}
}

func TestPlusSharedCacheSessionUnknownSessionWSHTTPParityAnd200kRotation(t *testing.T) {
	h, e, a1, a2, mock := setupPlusParityHandler(t, "auto")

	type allocRecord struct {
		scope       string
		limit       int
		credentials []string
		iteration   int
		sessionID   string
	}
	var allocs []allocRecord
	seedIteration := 0
	var currentID string
	var iteration, roundLimit int
	e.nextUnknownSession = func(_ context.Context, scope string, limit int, credentials ...string) (database.SIWCUnknownSession, error) {
		if currentID == "" || iteration >= roundLimit {
			id, err := uuid.NewV7()
			require.NoError(t, err)
			currentID = id.String()
			iteration = 0
			roundLimit = limit
		}
		if seedIteration > 0 {
			iteration = seedIteration
			seedIteration = 0
		}
		iteration++
		require.Equal(t, limit, roundLimit)
		allocs = append(allocs, allocRecord{scope: scope, limit: limit, credentials: append([]string(nil), credentials...), iteration: iteration, sessionID: currentID})
		return database.SIWCUnknownSession{SessionID: currentID, Iteration: iteration, RoundLimit: roundLimit}, nil
	}

	body := `{"model":"gpt-6-astra","instructions":"shared-system-prefix","input":[{"role":"user","content":"hello"}],"stream":true}`
	searchBody := `{"model":"gpt-6-astra","instructions":"shared-system-prefix","tools":[{"type":"web_search"}],"input":[{"role":"user","content":"search hello"}],"stream":true}`

	// WS -> HTTP (supplemented_session_http) -> HTTP (explicit mode) -> WS -> HTTP (search-first).
	ws1 := invokePlusParityRequest(t, h, mock, a1, 7, false, nil, body)
	require.Equal(t, "ws", ws1.transport)
	http1 := invokePlusParityRequest(t, h, mock, a2, 7, true, nil, body)
	require.Equal(t, "http", http1.transport)
	require.Equal(t, "supplemented_session_http", http1.diag.TransportDecision)
	a1.SIWCTransport = "http"
	http2 := invokePlusParityRequest(t, h, mock, a1, 7, false, nil, body)
	require.Equal(t, "http", http2.transport)
	a1.SIWCTransport = "auto"
	ws2 := invokePlusParityRequest(t, h, mock, a2, 7, false, nil, body)
	require.Equal(t, "ws", ws2.transport)
	http3 := invokePlusParityRequest(t, h, mock, a1, 7, false, nil, searchBody)
	require.Equal(t, "http", http3.transport)
	require.Equal(t, siwcSearchFirstHTTP, http3.diag.TransportDecision)

	results := []plusParityResult{ws1, http1, http2, ws2, http3}
	wantSources := []string{"unknown_session_ws", "unknown_session_http", "unknown_session_http", "unknown_session_ws", "unknown_session_http"}
	wantScope := codexIdentityDigest(siwcPlusSharedUnknownSessionDomain, "key:7", "gpt-6-astra")
	require.Len(t, allocs, len(results))
	sharedID := ws1.sessionID
	requireSIWCWireUUID(t, sharedID, 7)
	for i, res := range results {
		require.Equal(t, wantScope, allocs[i].scope)
		require.Equal(t, plusSharedUnknownSessionRounds, allocs[i].limit)
		require.Empty(t, allocs[i].credentials)
		require.Equal(t, i+1, allocs[i].iteration, "WS and HTTP must share one monotonic rotation counter")
		require.Equal(t, sharedID, res.sessionID)
		require.Equal(t, sharedID, res.threadID)
		require.Equal(t, wantSources[i], res.diag.CacheSessionSource)
		require.Equal(t, sharedID[:8], res.diag.CacheSessionIDPrefix)
		require.Equal(t, wantSources[i], gjson.Get(res.diagJSON, "siwc.cache_session_source").String())
		require.Equal(t, sharedID[:8], gjson.Get(res.diagJSON, "siwc.cache_session_id_prefix").String())
	}

	// Seed the shared counter near the 200,000-round floor and verify WS/HTTP rotate together.
	mock.mu.Lock()
	mock.requests = nil
	mock.mu.Unlock()
	allocs = nil
	seedIteration = plusSharedUnknownSessionRounds - 2

	preRotateWS := invokePlusParityRequest(t, h, mock, a1, 7, false, nil, body)
	preRotateHTTP := invokePlusParityRequest(t, h, mock, a2, 7, true, nil, body)
	postRotateHTTP := invokePlusParityRequest(t, h, mock, a1, 7, true, nil, body)
	postRotateWS := invokePlusParityRequest(t, h, mock, a2, 7, false, nil, body)

	require.Equal(t, plusSharedUnknownSessionRounds-1, allocs[0].iteration)
	require.Equal(t, plusSharedUnknownSessionRounds, allocs[1].iteration)
	require.Equal(t, 1, allocs[2].iteration)
	require.Equal(t, 2, allocs[3].iteration)
	require.Equal(t, preRotateWS.sessionID, preRotateHTTP.sessionID)
	require.NotEqual(t, preRotateHTTP.sessionID, postRotateHTTP.sessionID, "round 200001 must rotate to a fresh batch")
	require.Equal(t, postRotateHTTP.sessionID, postRotateWS.sessionID, "WS must immediately reuse the batch HTTP rotated into")
}

func TestPlusSharedCacheSessionExplicitIdentityWSHTTPParity(t *testing.T) {
	h, _, a1, a2, mock := setupPlusParityHandler(t, "auto")

	headers := map[string]string{"Session-Id": testRootSessionA, "Thread-Id": testLeafSessionA}
	explicitBody := `{"model":"gpt-6-astra","prompt_cache_key":"explicit-pck","input":[{"role":"user","content":"explicit turn"}],"stream":true}`
	searchExplicit := `{"model":"gpt-6-astra","prompt_cache_key":"explicit-pck","tools":[{"type":"web_search"}],"input":[{"role":"user","content":"explicit search"}],"stream":true}`

	ws1 := invokePlusParityRequest(t, h, mock, a1, 7, false, headers, explicitBody)
	http1 := invokePlusParityRequest(t, h, mock, a2, 7, false, headers, searchExplicit)
	a1.SIWCTransport = "http"
	http2 := invokePlusParityRequest(t, h, mock, a1, 7, false, headers, explicitBody)
	a1.SIWCTransport = "auto"
	ws2 := invokePlusParityRequest(t, h, mock, a2, 7, true, headers, explicitBody)

	wantSession, wantThread := siwcPlusSharedWireIDs("key:7", testRootSessionA, testLeafSessionA)
	wantPCK := siwcPlusSharedPromptCacheKey("key:7", "explicit-pck")
	for _, res := range []plusParityResult{ws1, http1, http2, ws2} {
		require.Equal(t, wantSession, res.sessionID)
		require.Equal(t, wantThread, res.threadID)
		require.Equal(t, wantPCK, res.promptKey)
		require.Equal(t, "explicit_shared", res.diag.CacheSessionSource)
		require.Equal(t, wantSession[:8], res.diag.CacheSessionIDPrefix)
		require.Nil(t, res.diag.UnknownSession)
	}
	require.NotEqual(t, wantSession, wantThread)

	// Continuation by previous_response_id + explicit headers across HTTP -> WS with identical body.
	contBody := `{"model":"gpt-6-astra","prompt_cache_key":"explicit-pck","previous_response_id":` + fmt.Sprintf("%q", http1.responseID) + `,"input":[{"role":"user","content":"continue explicit"}],"stream":true}`
	a1.SIWCTransport = "http"
	httpCont := invokePlusParityRequest(t, h, mock, a1, 7, false, headers, contBody)
	a1.SIWCTransport = "auto"
	wsCont := invokePlusParityRequest(t, h, mock, a2, 7, false, headers, contBody)
	require.Equal(t, "http", httpCont.transport)
	require.Equal(t, "ws", wsCont.transport)
	require.Equal(t, wantSession, wsCont.sessionID)
	require.Equal(t, wantThread, wsCont.threadID)
	require.Equal(t, wantSession, httpCont.sessionID)
	require.Equal(t, wantThread, httpCont.threadID)
	require.Equal(t, wantPCK, wsCont.promptKey)
	require.Equal(t, wantPCK, httpCont.promptKey)

	// prompt_cache_key without Session-Id still converges on the same (owner, model) batch across WS and HTTP.
	mock.mu.Lock()
	mock.requests = nil
	mock.mu.Unlock()
	pckBody := `{"model":"gpt-6-astra","prompt_cache_key":"cache-only-pck","input":[{"role":"user","content":"cache only"}],"stream":true}`
	pckWS := invokePlusParityRequest(t, h, mock, a1, 7, false, nil, pckBody)
	pckHTTP := invokePlusParityRequest(t, h, mock, a2, 7, true, nil, pckBody)
	require.Equal(t, "ws", pckWS.transport)
	require.Equal(t, "http", pckHTTP.transport)
	require.Equal(t, pckWS.sessionID, pckHTTP.sessionID)
	require.Equal(t, siwcPlusSharedPromptCacheKey("key:7", "cache-only-pck"), pckWS.promptKey)
	require.Equal(t, pckWS.promptKey, pckHTTP.promptKey)

	// ID-only continuation without headers also shares the same pool batch across WS -> HTTP.
	idOnlyWS := invokePlusParityRequest(t, h, mock, a1, 7, false, nil, siwcTestBody(pckWS.responseID, "continue by id"))
	idOnlyHTTP := invokePlusParityRequest(t, h, mock, a1, 7, true, nil, siwcTestBody(pckWS.responseID, "continue by id"))
	require.Equal(t, "ws", idOnlyWS.transport)
	require.Equal(t, "http", idOnlyHTTP.transport)
	require.Equal(t, pckWS.sessionID, idOnlyHTTP.sessionID)
	require.Equal(t, idOnlyWS.sessionID, idOnlyHTTP.sessionID)
	require.Equal(t, idOnlyWS.promptKey, idOnlyHTTP.promptKey)
}

func TestPlusSharedCacheSessionDownstreamWSAndHTTPIngressParity(t *testing.T) {
	h, e, a1, a2, mock := setupPlusParityHandler(t, "auto")
	e.nextUnknownSession = h.db.NextSIWCConvergedSession

	router := gin.New()
	router.GET("/v1/responses", func(c *gin.Context) {
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		h.ResponsesWebSocket(c)
	})
	server := httptest.NewServer(router)
	defer server.Close()

	sendWS := func(label, frame string, headers http.Header) {
		t.Helper()
		a1.SIWCTransport, a2.SIWCTransport = "auto", "auto"
		conn, _, err := ws.Dial(t.Context(), server.URL+"/v1/responses", &ws.DialOptions{HTTPHeader: headers})
		require.NoError(t, err, label)
		defer conn.Close(ws.StatusNormalClosure, "")
		writeCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, conn.Write(writeCtx, ws.MessageText, []byte(frame)), label)
		readCtx, readCancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer readCancel()
		for {
			_, data, err := conn.Read(readCtx)
			require.NoError(t, err, label)
			kind := gjson.GetBytes(data, "type").String()
			require.NotEqual(t, "error", kind, "%s: %s", label, string(data))
			if kind == "response.completed" {
				return
			}
		}
	}
	sendHTTP := func(label, body string, headers http.Header) {
		t.Helper()
		a1.SIWCTransport, a2.SIWCTransport = "http", "http"
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
		for k, values := range headers {
			for _, v := range values {
				c.Request.Header.Add(k, v)
			}
		}
		h.Responses(c)
		require.Equal(t, http.StatusOK, w.Code, "%s: %s", label, w.Body.String())
	}

	// 1. Explicit session via Session-Id header on downstream WS handshake and HTTP.
	explicitHeaders := http.Header{"Session-Id": {testRootSessionA}}
	sendWS("header_ws", `{"type":"response.create","model":"gpt-6-astra","input":"hello"}`, explicitHeaders)
	sendHTTP("header_http", `{"model":"gpt-6-astra","input":"hello","stream":true}`, explicitHeaders)

	// 2. Explicit session via client_metadata on downstream WS frame and HTTP body.
	meta := fmt.Sprintf(`{"session_id":%q,"thread_id":%q}`, testRootSessionB, testRootSessionB)
	sendWS("metadata_ws", `{"type":"response.create","model":"gpt-6-astra","input":"hello","client_metadata":`+meta+`}`, nil)
	sendHTTP("metadata_http", `{"model":"gpt-6-astra","input":"hello","stream":true,"client_metadata":`+meta+`}`, nil)

	// 3. No explicit session on downstream WS frame and HTTP body.
	sendWS("unknown_ws", `{"type":"response.create","model":"gpt-6-astra","input":"hello"}`, nil)
	sendHTTP("unknown_http", `{"model":"gpt-6-astra","input":"hello","stream":true}`, nil)

	seen := mock.snapshot()
	require.Len(t, seen, 6)
	wantS1, wantT1 := siwcPlusSharedWireIDs("key:7", testRootSessionA, testRootSessionA)
	require.Equal(t, wantS1, seen[0].Header.Get("Session-Id"))
	require.Equal(t, wantT1, seen[0].Header.Get("Thread-Id"))
	require.Equal(t, wantS1, seen[1].Header.Get("Session-Id"))
	require.Equal(t, wantT1, seen[1].Header.Get("Thread-Id"))

	wantS2, wantT2 := siwcPlusSharedWireIDs("key:7", testRootSessionB, testRootSessionB)
	require.Equal(t, wantS2, seen[2].Header.Get("Session-Id"))
	require.Equal(t, wantT2, seen[2].Header.Get("Thread-Id"))
	require.Equal(t, wantS2, seen[3].Header.Get("Session-Id"))
	require.Equal(t, wantT2, seen[3].Header.Get("Thread-Id"))

	require.Equal(t, "ws", seen[4].Transport)
	require.Equal(t, "http", seen[5].Transport)
	require.Equal(t, seen[4].Header.Get("Session-Id"), seen[5].Header.Get("Session-Id"))
	require.Equal(t, seen[4].Header.Get("Thread-Id"), seen[5].Header.Get("Thread-Id"))
	require.NotEqual(t, wantS1, seen[4].Header.Get("Session-Id"))
}

func TestPlusSharedCacheSessionWSFallbackHTTPPreservesSessionID(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		for _, cause := range []string{"payload_size", "message_too_big_1009", "handshake_unavailable", "capacity_http", "missing_history_rebuild", "capacity_http_missing_history"} {
			t.Run(fmt.Sprintf("explicit=%t/%s", explicit, cause), func(t *testing.T) {
				h, e, a1, _, mock := setupPlusParityHandler(t, "auto")
				e.nextUnknownSession = h.db.NextSIWCConvergedSession

				var headers map[string]string
				if explicit {
					headers = map[string]string{"Session-Id": testRootSessionA, "Thread-Id": testLeafSessionA}
				}
				// Warm up over WS to establish the expected outbound Session-Id / prompt_cache_key.
				warmup := invokePlusParityRequest(t, h, mock, a1, 7, false, headers, siwcTestBody("", "warmup"))
				require.Equal(t, "ws", warmup.transport)
				wantSession := warmup.sessionID
				require.NotEmpty(t, wantSession)

				var body string
				switch cause {
				case "payload_size":
					e.maxPayload = 128
					body = siwcTestBody("", strings.Repeat("x", 2048))
				case "message_too_big_1009":
					mock.closeBeforeEvents.Store(int64(ws.StatusMessageTooBig))
					body = siwcTestBody("", "close with 1009")
				case "handshake_unavailable", "missing_history_rebuild":
					e.mu.Lock()
					for _, p := range e.connections {
						p.resetWebsocket()
					}
					e.mu.Unlock()
					mock.handshakeStatus.Store(426)
					if cause == "missing_history_rebuild" {
						body = siwcTestBody("resp_siwc_evicted_from_cache", "rebuild missing history then fallback to HTTP")
					} else {
						body = siwcTestBody("", "handshake rejected")
					}
				case "capacity_http", "capacity_http_missing_history":
					UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
						s.SIWCWSMaxConnections = 1
						return s
					})
					v, _, err := e.credentials(t.Context(), a1, "")
					require.NoError(t, err)
					p, release, err := e.acquire(t.Context(), a1, v, "key:7", "occupied-thread", "gpt-6-astra", "", warmup.responseID)
					require.NoError(t, err)
					defer release()
					p.active++
					defer func() { p.active-- }()
					if cause == "capacity_http_missing_history" {
						body = siwcTestBody("resp_siwc_evicted_from_cache", "capacity fallback rebuilds missing history")
					} else {
						body = siwcTestBody("", "new conversation under full WS pool")
					}
				}

				res := invokePlusParityRequest(t, h, mock, a1, 7, false, headers, body)
				require.Equal(t, "http", res.transport)
				require.Equal(t, wantSession, res.sessionID)
				require.Equal(t, wantSession[:8], res.diag.CacheSessionIDPrefix)
				if explicit {
					wantSessionID, wantThreadID := siwcPlusSharedWireIDs("key:7", testRootSessionA, testLeafSessionA)
					require.Equal(t, wantSessionID, res.sessionID)
					require.Equal(t, wantThreadID, res.threadID)
					require.Equal(t, "explicit_shared", res.diag.CacheSessionSource)
				} else {
					require.Equal(t, wantSession, res.threadID)
					require.Equal(t, "unknown_session_http", res.diag.CacheSessionSource)
					switch cause {
					case "missing_history_rebuild":
						require.Contains(t, []string{"cache_miss_no_live_connection", "cache_miss_http"}, res.diag.HistoryRestart)
						require.Equal(t, "applied", res.diag.UnknownSession.Result)
					case "capacity_http_missing_history":
						require.Equal(t, "cache_miss_http", res.diag.HistoryRestart)
						require.Equal(t, "applied", res.diag.UnknownSession.Result)
					}
				}
			})
		}
	}
}

func TestPlusSharedCacheSessionRetryAcrossAccountsReusesUnknownSession(t *testing.T) {
	h, e, a1, a2, mock := setupPlusParityHandler(t, "auto")
	var allocations atomic.Int32
	e.nextUnknownSession = func(ctx context.Context, scope string, limit int, credentials ...string) (database.SIWCUnknownSession, error) {
		allocations.Add(1)
		return h.db.NextSIWCConvergedSession(ctx, scope, limit, credentials...)
	}

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	body := `{"model":"gpt-6-astra","input":[{"role":"user","content":"retry across accounts"}],"stream":true}`
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	raw := []byte(body)
	h.resolveRequestSessionIdentityForContext(c, raw)

	mock.handshakeStatus.Store(426)
	ctxWS := ensureTransportTrace(WithPayloadRuleIdentity(c.Request.Context(), h.payloadRuleIdentity(c).WithSelectedAccount(a1, h.store)))
	resp1, err := ExecuteSIWCRequest(ctxWS, a1, raw, "")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp1.Body)
	resp1.Body.Close()
	require.NoError(t, err)
	require.EqualValues(t, 1, allocations.Load())

	// Same logical request retried on an HTTP-only Plus account reuses the binding's assigned batch ID.
	a2.SIWCTransport = "http"
	ctxHTTP := ensureTransportTrace(WithPayloadRuleIdentity(c.Request.Context(), h.payloadRuleIdentity(c).WithSelectedAccount(a2, h.store)))
	resp2, err := ExecuteSIWCRequest(ctxHTTP, a2, raw, "")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()
	require.NoError(t, err)
	require.EqualValues(t, 1, allocations.Load(), "same-request retry must reuse binding.unknownSessionState without a second DB allocation")

	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, "http", seen[0].Transport)
	require.Equal(t, "http", seen[1].Transport)
	require.Equal(t, seen[0].Header.Get("Session-Id"), seen[1].Header.Get("Session-Id"))
	require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
}

func TestPlusSharedCacheSessionNonPlusGroupsRegression(t *testing.T) {
	for _, tc := range []struct {
		name    string
		groups  []string
		enabled bool
	}{
		{name: "uf", groups: []string{"uf"}, enabled: true},
		{name: "promax", groups: []string{"promax"}, enabled: true},
		{name: "refund", groups: []string{"退款"}, enabled: true},
		{name: "sw", groups: []string{"sw"}, enabled: true},
		{name: "plus_uf", groups: []string{"plus", "uf"}, enabled: true},
		{name: "plus_switch_off", groups: []string{"Plus"}, enabled: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupPlusSharedCacheTest(t, tc.enabled)
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
				s.SIWCUnknownSessionEnabled = true
				s.SIWCUnknownSessionRounds = 100
				return s
			})
			h, e, a1, mock := siwcTestHandler(t)
			e.store = h.store
			a1.SIWCTransport = "auto"
			a2 := newPlusTestAccount(a1.ID()+1, "auto")
			h.store.AddAccount(a2)
			h.store.SetGroupName(5, tc.groups[0])
			groupIDs := []int64{5}
			for i, g := range tc.groups[1:] {
				h.store.SetGroupName(6+int64(i), g)
				groupIDs = append(groupIDs, 6+int64(i))
			}
			require.True(t, h.store.ApplyAccountGroups(a1.ID(), groupIDs))
			require.True(t, h.store.ApplyAccountGroups(a2.ID(), groupIDs))

			var allocations atomic.Int32
			var scopes []string
			var limits []int
			e.nextUnknownSession = func(ctx context.Context, scope string, limit int, credentials ...string) (database.SIWCUnknownSession, error) {
				allocations.Add(1)
				scopes = append(scopes, scope)
				limits = append(limits, limit)
				return h.db.NextSIWCConvergedSession(ctx, scope, limit, credentials...)
			}

			body := siwcTestBody("", "stateless")
			httpRes := invokePlusParityRequest(t, h, mock, a1, 7, true, nil, body)
			require.Equal(t, "http", httpRes.transport)
			require.Zero(t, allocations.Load(), "non-Plus supplemented_session_http must still skip unknown-session allocation")

			ws1 := invokePlusParityRequest(t, h, mock, a1, 7, false, nil, body)
			ws2 := invokePlusParityRequest(t, h, mock, a2, 7, false, nil, body)
			require.Equal(t, "ws", ws1.transport)
			require.Equal(t, "ws", ws2.transport)
			require.EqualValues(t, 2, allocations.Load())
			require.NotEqual(t, scopes[0], scopes[1], "non-Plus accounts keep per-account unknown-session scope")
			require.Equal(t, []int{100, 100}, limits, "non-Plus keeps configured rounds without the 200k Plus floor")
			require.NotEqual(t, ws1.sessionID, ws2.sessionID)
			require.Equal(t, "unknown_convergence", ws1.diag.CacheSessionSource)
			require.Equal(t, "unknown_convergence", ws2.diag.CacheSessionSource)

			// Explicit sessions remain account-scoped.
			headers := map[string]string{"Session-Id": testRootSessionA, "Thread-Id": testLeafSessionA}
			exp1 := invokePlusParityRequest(t, h, mock, a1, 7, false, headers, body)
			exp2 := invokePlusParityRequest(t, h, mock, a2, 7, false, headers, body)
			require.NotEqual(t, exp1.sessionID, exp2.sessionID)
			require.Equal(t, "client", exp1.diag.CacheSessionSource)
			seen := mock.snapshot()
			require.NotEmpty(t, seen)
		})
	}
}
