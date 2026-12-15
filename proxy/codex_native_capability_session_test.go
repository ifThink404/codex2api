package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type nativeSessionFixture struct {
	h           *Handler
	old, target *auth.Account
	native      *nativeCapMock
	sw          *siwcMock
	thread, key string
	generation  uint64
}

func newNativeSessionFixture(t *testing.T, binding string) *nativeSessionFixture {
	t.Helper()
	prior := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prior) })
	settings := DefaultRuntimeSettings()
	settings.CodexSessionFailoverEnabled = true
	settings.CodexForkAccountFallbackEnabled = true
	settings.CodexSessionFailoverPreserveInput = true
	settings.CodexForceWebsocket = false
	ApplyRuntimeSettings(settings)
	native := setupNativeCapMock(t)
	h, _, target, sw := siwcTestHandler(t)
	h.store.SetMaxRetries(0)
	h.store.SetMaxRateLimitRetries(0)
	configureRefundCapabilityAccount(target)
	target.AccountID = NewUpstreamSessionUUID()
	old := makeRefundCapabilityAccount(9501)
	old.AccountID = NewUpstreamSessionUUID()
	h.store.AddAccount(old)
	thread := NewUpstreamSessionUUID()
	f := &nativeSessionFixture{h: h, old: old, target: target, native: native, sw: sw, thread: thread, key: sessionAffinityKey(thread, 7)}
	if binding != "persistent_only" {
		h.store.BindSessionAffinity(f.key, old, "")
	}
	if binding != "live" {
		f.generation = 2
		rec := database.SessionContinuityRecord{ThreadID: thread, AccountID: old.ID(), PreviousAccountID: 9500, UpstreamMode: "siwc", NumberKnown: true,
			FailoverCount: f.generation, LastFailoverReason: "account_paused", LastFailoverAt: time.Now().Add(-time.Hour), LossyContextRestart: true, PreserveRestartInput: true, LastSeen: time.Now().Add(-time.Hour)}
		_, err := h.db.CommitSessionContinuity(t.Context(), hashRiskIdentity(f.key), rec)
		require.NoError(t, err)
	}
	return f
}

func (f *nativeSessionFixture) disable() {
	f.old.Mu().Lock()
	f.old.SIWCEnabled = false
	f.old.Mu().Unlock()
	atomic.StoreInt32(&f.old.DispatchPaused, 1)
}

func (f *nativeSessionFixture) headers() http.Header {
	hdr := make(http.Header)
	hdr.Set("Authorization", "Bearer synthetic-fixture")
	hdr.Set("Content-Type", "application/json")
	hdr.Set("Session-Id", f.thread)
	hdr.Set("Thread-Id", f.thread)
	hdr.Set("X-Codex-Window-Id", f.thread+":0")
	return hdr
}

func (f *nativeSessionFixture) body(t *testing.T, variant string) []byte {
	t.Helper()
	meta := map[string]any{"thread_id": f.thread, "session_id": f.thread, "window_id": f.thread + ":0", "thread_source": "user", "request_kind": "turn"}
	input := []any{gin.H{"role": "user", "content": "List the dates."}}
	msg := gin.H{"model": "gpt-6.3-astra", "input": input, "stream": false, "client_metadata": gin.H{"x-codex-turn-metadata": meta}}
	switch variant {
	case "ordinary":
		msg["reasoning"] = gin.H{"effort": "high"}
	case "audio":
		msg["input"] = []any{gin.H{"role": "user", "content": []any{gin.H{"type": "input_audio", "audio_url": testNativeCapWavURL}}}}
	case "history":
		msg["input"] = append([]any{gin.H{"type": "configuration_update", "reasoning": gin.H{"effort": "disabled"}}}, input...)
	case "persistent":
		msg["reasoning"] = gin.H{"effort": "persistent"}
	case "metadata":
		meta["reasoning_effort"] = "persistent"
	default:
		msg["reasoning"] = gin.H{"effort": "disabled"}
	}
	switch variant {
	case "stream":
		msg["stream"] = true
	case "chat":
		msg["messages"] = input
		delete(msg, "input")
		msg["reasoning_effort"] = "disabled"
	case "ws":
		delete(msg, "stream")
		msg["type"] = "response.create"
	case "pair":
		msg["input"] = append(input, gin.H{"type": "function_call", "call_id": "call_day", "name": "get_day", "arguments": "{}"}, gin.H{"type": "function_call_output", "call_id": "call_day", "output": "Tuesday"}, gin.H{"role": "user", "content": "Confirm the day."})
	case "orphan":
		msg["input"] = append([]any{gin.H{"type": "function_call_output", "call_id": "call_lost", "output": "Tuesday"}}, input...)
	case "unknown_previous":
		msg["previous_response_id"] = "resp_" + NewUpstreamSessionUUID()
	case "legacy":
		delete(msg, "client_metadata")
	}
	b, err := json.Marshal(msg)
	require.NoError(t, err)
	return b
}

func (f *nativeSessionFixture) turn(t *testing.T, variant string) (*httptest.ResponseRecorder, *gin.Context) {
	t.Helper()
	path := "/v1/responses"
	if variant == "chat" {
		path = "/v1/chat/completions"
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(f.body(t, variant)))
	c.Request.Header = f.headers()
	if variant == "wrong_thread" {
		c.Request.Header.Set("X-Codex-Window-Id", NewUpstreamSessionUUID()+":0")
	}
	if variant == "legacy" {
		c.Request.Header.Del("X-Codex-Window-Id")
	}
	attachUpstreamTrace(c, f.h.store)
	finish := f.h.beginServiceErrorAudit(c)
	if variant == "chat" {
		f.h.ChatCompletions(c)
	} else {
		f.h.Responses(c)
	}
	finish()
	return w, c
}

func (f *nativeSessionFixture) record(t *testing.T) database.SessionContinuityRecord {
	t.Helper()
	rec, ok, err := f.h.db.ReadSessionContinuity(t.Context(), hashRiskIdentity(f.key))
	require.NoError(t, err)
	require.True(t, ok)
	return rec
}

func (f *nativeSessionFixture) checkOwner(t *testing.T, id int64, generation uint64) {
	t.Helper()
	live, found := f.h.store.SessionAffinityAccountID(f.key)
	require.True(t, found)
	require.Equal(t, id, live)
	if generation > 0 {
		rec := f.record(t)
		require.Equal(t, id, rec.AccountID)
		require.Equal(t, generation, rec.FailoverCount)
		require.Equal(t, "siwc", rec.UpstreamMode)
	}
	require.Zero(t, f.old.GetActiveRequests())
	require.Zero(t, f.target.GetActiveRequests())
}

func TestNativeCapabilitySessionMigratesOnce(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	for _, binding := range []string{"live", "restored", "persistent_only"} {
		for _, variant := range []string{"persistent", "disabled", "history", "audio", "metadata", "pair", "stream", "chat", "legacy"} {
			t.Run(binding+"/"+variant, func(t *testing.T) {
				f := newNativeSessionFixture(t, binding)
				f.disable()
				for i, kind := range []string{variant, "history", "ordinary"} {
					w, c := f.turn(t, kind)
					require.Equal(t, http.StatusOK, w.Code, w.Body.String())
					require.NotContains(t, w.Body.String(), "session_model_unavailable")
					if kind == "stream" {
						require.Contains(t, w.Body.String(), "response.completed")
					}
					require.Len(t, f.native.snapshot(), min(i+1, 2))
					require.Len(t, f.sw.snapshot(), max(i-1, 0))
					if i == 0 {
						d := usageRequestDiagnosticState(c).AccountFailover
						require.NotNil(t, d)
						require.Equal(t, "switched", d.Result)
						require.Equal(t, "account_paused", d.TriggerReason)
						require.Equal(t, f.old.ID(), d.PreviousAccountID)
						require.False(t, selectionTraceForRequest(c).SessionModelDenied())
						first := f.native.snapshot()[0]
						require.Equal(t, f.target.AccessToken, first.Token)
						if kind == "pair" {
							require.Contains(t, string(first.Body), "Tuesday")
							require.Contains(t, string(first.Body), "Confirm the day.")
							require.Equal(t, 2, strings.Count(string(first.Body), "call_day"))
						}
						if kind == "audio" {
							require.Contains(t, string(first.Body), "input_audio")
						}
					}
					f.checkOwner(t, f.target.ID(), f.generation+1)
				}
			})
		}
	}
}

func TestNativeCapabilitySessionOtherOwnerFailures(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	for _, mode := range []string{"disabled", "route_off", "model_removed", "paused_route_on", "deleted", "hard_window", "strict"} {
		t.Run(mode, func(t *testing.T) {
			f := newNativeSessionFixture(t, "restored")
			switch mode {
			case "disabled":
				atomic.StoreInt32(&f.old.Disabled, 1)
			case "route_off":
				f.old.SIWCEnabled = false
			case "paused_route_on":
				atomic.StoreInt32(&f.old.DispatchPaused, 1)
			case "model_removed":
				f.old.Models = []string{"gpt-6-astra"}
				f.old.CodexCapabilityFallbackEnabled = false
			case "deleted":
				f.h.store.RemoveAccount(f.old.ID())
			case "hard_window":
				for _, a := range []*auth.Account{f.old, f.target} {
					f.h.store.ApplyAccountSessionCapacity(a.ID(), true, 1, 120)
				}
				require.True(t, f.h.store.AdmitAccountSession(f.old, f.key, time.Now()))
				f.disable()
			case "strict":
				UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexForkAccountFallbackEnabled = false; return s })
				f.disable()
			}
			w, _ := f.turn(t, "disabled")
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Len(t, f.native.snapshot(), 1)
			require.Equal(t, f.target.AccessToken, f.native.snapshot()[0].Token)
			require.Empty(t, f.sw.snapshot())
			f.checkOwner(t, f.target.ID(), f.generation+1)
			if mode == "hard_window" {
				active, _ := f.h.store.AccountSessionAccountID(f.key, time.Now())
				require.Equal(t, f.target.ID(), active)
				used, _ := f.h.store.AccountSessionSlotCounts(f.old.ID(), time.Now())
				require.Zero(t, used)
			}
		})
	}
}

// The ordinary SIWC route remains usable. Only the native call needs a borrower.
func TestNativeCapabilitySessionBorrowPreservesOwner(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	for _, binding := range []string{"live", "restored", "persistent_only"} {
		for _, mode := range []string{"not_enabled", "cooldown", "hard_window", "native_429"} {
			t.Run(binding+"/"+mode, func(t *testing.T) {
				f := newNativeSessionFixture(t, binding)
				calls := 1
				switch mode {
				case "not_enabled":
					f.old.CodexCapabilityFallbackEnabled = false
				case "hard_window":
					for _, a := range []*auth.Account{f.old, f.target} {
						f.h.store.ApplyAccountSessionCapacity(a.ID(), true, 1, 120)
					}
					require.True(t, f.h.store.AdmitAccountSession(f.old, f.key, time.Now()))
					fallthrough
				case "cooldown":
					f.h.store.MarkNativeCapabilityCooldown(f.old, time.Minute, "test")
				case "native_429":
					calls++
					f.native.responder = nativeSessionLimitFirst
				}
				w, c := f.turn(t, "history")
				require.Equal(t, 200, w.Code, w.Body.String())
				attempts := f.native.snapshot()
				require.Len(t, attempts, calls)
				require.Equal(t, f.target.AccessToken, attempts[calls-1].Token)
				require.Equal(t, f.old.ID(), usageRequestDiagnosticState(c).PreservedAccountID)
				require.Empty(t, f.sw.snapshot())
				if calls == 2 {
					require.Equal(t, f.old.AccessToken, attempts[0].Token)
					require.True(t, f.old.IsNativeCapabilityRateLimited(time.Now()))
				}
				// A second capability turn must not hit the cooling account again.
				w, _ = f.turn(t, "disabled")
				require.Equal(t, 200, w.Code, w.Body.String())
				require.Len(t, f.native.snapshot(), calls+1)
				if id, found := f.h.store.SessionAffinityAccountID(f.key); found {
					require.Equal(t, f.old.ID(), id)
				}
				if mode == "hard_window" {
					id, _ := f.h.store.AccountSessionAccountID(f.key, time.Now())
					require.Equal(t, f.old.ID(), id)
					used, _ := f.h.store.AccountSessionSlotCounts(f.target.ID(), time.Now())
					require.Zero(t, used)
				}
				w, c = f.turn(t, "ordinary")
				require.Equal(t, 200, w.Code, w.Body.String())
				require.Len(t, f.sw.snapshot(), 1)
				require.Equal(t, f.old.ID(), usageRequestDiagnosticState(c).AdmittedAccountID)
				f.checkOwner(t, f.old.ID(), f.generation)
			})
		}
	}
}

func nativeSessionLimitFirst(n int, _ string, w http.ResponseWriter, _ *http.Request, _ []byte) {
	if n == 1 {
		w.Header().Set("Retry-After", "90")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"type":"rate_limit_error","code":"rate_limit_exceeded","message":"native rate limit","resets_in_seconds":90}}`))
		return
	}
	writeNativeCapSSE(w, "resp_recovered", "default", "ok")
}

func TestNativeCapabilitySessionRetryAfterSwitch(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	f := newNativeSessionFixture(t, "restored")
	other := makeRefundCapabilityAccount(9944)
	other.AccountID = NewUpstreamSessionUUID()
	f.h.store.AddAccount(other)
	f.disable()
	f.native.responder = nativeSessionLimitFirst
	w, c := f.turn(t, "history")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	attempts := f.native.snapshot()
	require.Len(t, attempts, 2)
	require.NotEqual(t, attempts[0].Token, attempts[1].Token)
	rec := f.record(t)
	require.Equal(t, fmt.Sprintf("native-at-%d", rec.AccountID), attempts[0].Token)
	require.Equal(t, rec.AccountID, usageRequestDiagnosticState(c).PreservedAccountID)
	w, c = f.turn(t, "ordinary")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, rec.AccountID, usageRequestDiagnosticState(c).AdmittedAccountID)
	f.checkOwner(t, rec.AccountID, f.generation+1)
	require.Zero(t, other.GetActiveRequests())
}

func TestNativeCapabilitySessionSafety(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	for _, tc := range []struct {
		mode   string
		status int
		code   string
	}{
		{"no_candidate", 503, "service_unavailable"},
		{"no_grant", 503, "service_unavailable"},
		{"no_permission", 503, "service_unavailable"},
		{"disabled_by_policy", 400, "session_model_unavailable"},
		{"wrong_thread", 400, "codex_session_identity_conflict"},
		{"unknown_previous", 400, "previous_response_not_found"},
		{"orphan", 400, "codex_session_failover_context_required"},
		{"borrower_full", 400, "account_session_capacity_exceeded"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f := newNativeSessionFixture(t, "restored")
			if tc.mode != "borrower_full" {
				f.disable()
			}
			kind := "history"
			switch tc.mode {
			case "no_candidate":
				f.h.store.MarkNativeCapabilityCooldown(f.target, time.Minute, "test")
			case "no_grant":
				f.target.SIWCGranted = false
			case "no_permission":
				f.h.store.ApplyAccountAllowedAPIKeys(f.target.ID(), []int64{889})
				extra := makeRefundCapabilityAccount(9503)
				extra.AccountID = NewUpstreamSessionUUID()
				f.h.store.AddAccount(extra)
				f.h.store.MarkNativeCapabilityCooldown(extra, time.Minute, "test")
			case "disabled_by_policy":
				UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
					s.CodexForkAccountFallbackEnabled = false
					s.CodexSessionFailoverEnabled = false
					return s
				})
			case "borrower_full":
				f.old.CodexCapabilityFallbackEnabled = false
				for _, a := range []*auth.Account{f.old, f.target} {
					f.h.store.ApplyAccountSessionCapacity(a.ID(), true, 1, 120)
				}
				require.True(t, f.h.store.AdmitAccountSession(f.old, f.key, time.Now()))
				require.True(t, f.h.store.AdmitAccountSession(f.target, "another-session", time.Now()))
			default:
				kind = tc.mode
			}
			w, _ := f.turn(t, kind)
			require.Equal(t, tc.status, w.Code, w.Body.String())
			require.Equal(t, tc.code, gjson.GetBytes(w.Body.Bytes(), "error.code").String())
			require.Empty(t, f.native.snapshot())
			require.Empty(t, f.sw.snapshot())
			f.checkOwner(t, f.old.ID(), f.generation)
			if tc.mode == "disabled_by_policy" || tc.mode == "no_candidate" {
				events := serviceErrorTestPage(t, f.h)
				require.Len(t, events.Items, 1)
				diagnostic := events.Items[0].DispatchSelection
				require.Equal(t, "persistent", gjson.GetBytes(diagnostic, "native_capability_reason").String())
				require.Equal(t, "persistent_binding", gjson.GetBytes(diagnostic, "owner_source").String())
				require.NotContains(t, string(diagnostic), "List the dates.")
				require.NotContains(t, w.Body.String(), "native_capability_reason")
			}
		})
	}
}

func TestNativeCapabilitySessionWebSocket(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	f := newNativeSessionFixture(t, "persistent_only")
	f.disable()
	router := gin.New()
	done := make(chan struct{})
	router.GET("/v1/responses", func(c *gin.Context) {
		defer close(done)
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		f.h.ResponsesWebSocket(c)
	})
	server := httptest.NewServer(router)
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", f.headers())
	require.NoError(t, err)
	defer conn.Close()
	for range 2 {
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, conn.WriteMessage(websocket.TextMessage, f.body(t, "ws")))
		for {
			_, event, err := conn.ReadMessage()
			require.NoError(t, err)
			kind := gjson.GetBytes(event, "type").String()
			require.NotEqual(t, "error", kind, string(event))
			require.NotEqual(t, "response.failed", kind, string(event))
			if kind == "response.completed" {
				break
			}
		}
	}
	_ = conn.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("WebSocket did not release the request")
	}
	require.Len(t, f.native.snapshot(), 2)
	require.Empty(t, f.sw.snapshot())
	f.checkOwner(t, f.target.ID(), f.generation+1)
}
