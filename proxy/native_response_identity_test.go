package proxy

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func newNativeReplayFixture(t *testing.T, mode string) *nativeSessionFixture {
	t.Helper()
	binding := "live"
	if mode == "generation" || mode == "migration" {
		binding = "persistent_only"
	}
	f := newNativeSessionFixture(t, binding)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCForwardMode = database.SIWCForwardStateless
		return s
	})
	resetResponseCacheStateForTest(testResponseCacheConfig())
	t.Cleanup(resetResponseCacheForTest)
	switch mode {
	case "migration":
		f.disable()
	case "borrower":
		f.h.store.MarkNativeCapabilityCooldown(f.old, time.Minute, "temporary")
	}
	f.native.responder = func(i int, _ string, w http.ResponseWriter, _ *http.Request, _ []byte) {
		writeNativeCapSSE(w, fmt.Sprintf("resp_private_%d", i), "default", fmt.Sprintf("first-answer-%d", i))
	}
	return f
}

func (f *nativeSessionFixture) sendReplay(t *testing.T, keyID int64, b []byte) *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, keyID)
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: keyID})
	c.Request = httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/responses", bytes.NewReader(b))
	c.Request.Header = f.headers()
	attachUpstreamTrace(c, f.h.store)
	finish := f.h.beginServiceErrorAudit(c)
	defer finish()
	f.h.Responses(c)
	return w
}

func TestNativeResponseVerifiedContinuation(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	for _, mode := range []string{"live", "generation", "migration", "borrower"} {
		for _, next := range []string{"native", "siwc", "different-key", "different-thread", "eviction", "store-off", "orphan-tool", "revoked-executor", "changed-account"} {
			t.Run(mode+"/"+next, func(t *testing.T) {
				f := newNativeReplayFixture(t, mode)
				b := f.body(t, "pair")
				if next == "store-off" {
					b, _ = sjson.SetBytes(b, "store", false)
				}
				w := f.sendReplay(t, 7, b)
				require.Equal(t, 200, w.Code, w.Body.String())
				id := gjson.Get(w.Body.String(), "id").Str
				require.True(t, f.h.db.IsManagedCodexResponseID(id))
				require.NotContains(t, w.Body.String(), "resp_private")
				r, found, err := f.h.db.ReadCodexResponseID(t.Context(), id)
				require.NoError(t, err)
				require.True(t, found)
				require.Equal(t, nativeResponseKind, r.Kind)
				expected := f.old
				if mode == "migration" || mode == "borrower" {
					expected = f.target
				}
				require.Equal(t, expected.ID(), r.AccountID)
				wantGen := f.generation
				if mode == "migration" {
					wantGen++
				}
				require.Equal(t, wantGen, r.Generation)
				key := int64(7)
				want := 200
				variant := "disabled"
				switch next {
				case "siwc":
					variant = "ordinary"
				case "different-key":
					key = 6
					want = 400
				case "different-thread":
					f.thread = NewUpstreamSessionUUID()
					f.h.store.BindSessionAffinity(sessionAffinityKey(f.thread, 7), expected, "")
					want = 400
				case "eviction":
					resetResponseCacheStateForTest(testResponseCacheConfig())
					want = 409
				case "store-off":
					want = 409
				case "orphan-tool":
					variant = "orphan"
					want = 409
				case "revoked-executor":
					expected.Mu().Lock()
					expected.AccountID = NewUpstreamSessionUUID()
					expected.Mu().Unlock()
					want = 400
				case "changed-account":
					other := f.target
					if mode == "migration" {
						other = f.old
					}
					f.h.store.BindSessionAffinity(f.key, other, "")
					want = 400
				}
				b = f.body(t, variant)
				b, _ = sjson.SetBytes(b, "previous_response_id", id)
				if variant != "orphan" {
					b, _ = sjson.SetBytes(b, "input", "second-request")
				}
				w = f.sendReplay(t, key, b)
				require.Equal(t, want, w.Code, w.Body.String())
				calls := f.native.snapshot()
				sw := f.sw.snapshot()
				if want != 200 {
					require.Len(t, calls, 1)
					require.Empty(t, sw)
					return
				}
				require.NotEmpty(t, gjson.Get(w.Body.String(), "id").Str)
				var sent []byte
				if next == "siwc" {
					require.Len(t, sw, 1)
					require.Len(t, calls, 1)
					sent = sw[0].Body
				} else {
					require.Len(t, calls, 2)
					require.Empty(t, sw)
					sent = calls[1].Body
				}
				require.False(t, gjson.GetBytes(sent, "previous_response_id").Exists())
				require.NotContains(t, string(sent), id)
				for _, want := range []string{"first-answer-1", "second-request", "Tuesday", "List the dates."} {
					require.Equal(t, 1, bytes.Count(sent, []byte(want)), string(sent))
				}
			})
		}
	}
}

func TestNativeResponseRepeatedSocketTurns(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	f := newNativeReplayFixture(t, "borrower")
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
	prior := ""
	for i := 0; i < 3; i++ {
		b := f.body(t, "ws")
		if prior != "" {
			b, _ = sjson.SetBytes(b, "previous_response_id", prior)
		}
		if i == 2 {
			b, _ = sjson.SetBytes(b, "reasoning.effort", "high")
		}
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, conn.WriteMessage(websocket.TextMessage, b))
		created := ""
		for {
			_, ev, err := conn.ReadMessage()
			require.NoError(t, err)
			kind := responseEventType(ev)
			require.NotEqual(t, "error", kind, string(ev))
			require.NotEqual(t, "response.failed", kind, string(ev))
			if kind == "response.created" {
				created = gjson.GetBytes(ev, "response.id").Str
			}
			if kind == "response.completed" {
				id := gjson.GetBytes(ev, "response.id").Str
				require.NotEmpty(t, id)
				require.Equal(t, created, id)
				require.NotEqual(t, prior, id)
				require.Equal(t, i < 2, f.h.db.IsManagedCodexResponseID(id))
				prior = id
				break
			}
		}
	}
	conn.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("socket did not finish")
	}
	require.Len(t, f.native.snapshot(), 2)
	require.Len(t, f.sw.snapshot(), 1)
	body := string(f.sw.snapshot()[0].Body)
	for _, part := range []string{"first-answer-1", "first-answer-2"} {
		require.Equal(t, 1, strings.Count(body, part), body)
	}
}

func TestNativeResponseSparseAndInconsistentTerminal(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	for _, mode := range []string{"omitted", "conflict", "no-evidence"} {
		t.Run(mode, func(t *testing.T) {
			f := newNativeReplayFixture(t, "live")
			f.h.store.SetMaxRetries(3)
			f.native.responder = func(_ int, _ string, w http.ResponseWriter, _ *http.Request, _ []byte) {
				w.Header().Set("Content-Type", "text/event-stream")
				if mode != "no-evidence" {
					fmt.Fprint(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_begin\"}}\n\n")
				}
				tail := ""
				if mode == "conflict" {
					tail = `"id":"resp_different",`
				}
				fmt.Fprintf(w, "data: {\"type\":\"response.completed\",\"response\":{%s\"status\":\"completed\",\"usage\":{\"input_tokens\":2,\"output_tokens\":1},\"output\":[]}}\n\n", tail)
			}
			w := f.sendReplay(t, 7, f.body(t, "disabled"))
			require.Len(t, f.native.snapshot(), 1)
			require.Empty(t, f.sw.snapshot())
			if mode == "omitted" {
				require.Equal(t, 200, w.Code, w.Body.String())
				require.True(t, f.h.db.IsManagedCodexResponseID(gjson.Get(w.Body.String(), "id").Str))
				require.Equal(t, int64(2), gjson.Get(w.Body.String(), "usage.input_tokens").Int())
			} else {
				require.NotEqual(t, 200, w.Code, w.Body.String())
			}
		})
	}
}

func TestNativeCapabilityHardBindingDenial(t *testing.T) {
	f := newNativeSessionFixture(t, "live")
	f.old.CodexCapabilityFallbackEnabled = false
	ctx := context.WithValue(t.Context(), codexRouteRequestKey{}, codexRouteRequest{NativeCapability: true, Model: "gpt-6.3-astra"})
	ctx = context.WithValue(ctx, nativeCapabilityPoolKey{}, true)
	require.False(t, f.h.nativeCapabilityBindingDenied(ctx, f.key, false))
	require.False(t, f.h.nativeCapabilityBindingDenied(t.Context(), f.key, true))
	require.True(t, f.h.nativeCapabilityBindingDenied(ctx, f.key, true))
	require.True(t, f.h.nativeCapabilityBindingDenied(ctx, auth.RelatedSessionAffinityKey(f.key), false))
	f.old.CodexCapabilityFallbackEnabled = true
	f.h.store.MarkNativeCapabilityCooldown(f.old, time.Minute, "transient")
	require.True(t, f.h.nativeCapabilityBindingDenied(ctx, f.key, true), "native capability fallback stays disabled even when flag is true")
}

func TestNativeResponseFromSIWC(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	for _, keep := range []bool{false, true} {
		for _, mode := range []string{"current", "forward-all", "forward-off", "evicted", "thread", "key", "account", "opaque", "mismatched_tool"} {
			t.Run(fmt.Sprintf("preserve-%t/%s", keep, mode), func(t *testing.T) {
				f := newNativeReplayFixture(t, "live")
				setCipherPolicy(t, keep)
				if mode == "forward-all" || mode == "forward-off" {
					UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
						s.SIWCForwardMode = database.SIWCForwardAll
						if mode == "forward-off" {
							s.SIWCForwardMode = database.SIWCForwardOff
						}
						return s
					})
				}
				first := f.body(t, "ordinary")
				first, _ = sjson.SetBytes(first, "input.0.content", "original question")
				if mode == "opaque" {
					f.sw.output = []byte(`[{"type":"reasoning","summary":[],"encrypted_content":"secret-input"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"original reply"}]}]`)
				}
				w := f.sendReplay(t, 7, first)
				require.Equal(t, 200, w.Code, w.Body.String())
				id := gjson.Get(w.Body.String(), "id").Str
				require.NotEmpty(t, id)
				require.Len(t, f.sw.snapshot(), 1)
				require.Empty(t, f.native.snapshot())
				key := int64(7)
				switch mode {
				case "evicted":
					resetResponseCacheStateForTest(testResponseCacheConfig())
				case "thread":
					f.thread = NewUpstreamSessionUUID()
					f.h.store.BindSessionAffinity(sessionAffinityKey(f.thread, 7), f.old, "")
				case "key":
					key = 6
				case "account":
					f.old.Mu().Lock()
					f.old.AccountID = NewUpstreamSessionUUID()
					f.old.Mu().Unlock()
				}
				b := f.body(t, "disabled")
				b, _ = sjson.SetBytes(b, "previous_response_id", id)
				b, _ = sjson.SetBytes(b, "input.0.content", "second question")
				if mode == "mismatched_tool" {
					b, _ = sjson.SetRawBytes(b, "input", []byte(`[{"type":"function_call","call_id":"call_x","name":"read","arguments":"{}"},{"type":"custom_tool_call_output","call_id":"call_x","output":"bad"}]`))
				}
				w = f.sendReplay(t, key, b)
				require.Len(t, f.sw.snapshot(), 1)
				if mode == "current" || mode == "forward-all" || mode == "forward-off" {
					require.Equal(t, 200, w.Code, w.Body.String())
					require.True(t, f.h.db.IsManagedCodexResponseID(gjson.Get(w.Body.String(), "id").Str))
					require.Len(t, f.native.snapshot(), 1)
					native := f.native.snapshot()[0].Body
					require.NotContains(t, string(native), id)
					require.NotContains(t, string(native), "previous_response_id")
					require.Equal(t, 1, bytes.Count(native, []byte("original question")))
					require.Equal(t, 1, bytes.Count(native, []byte("second question")))
					require.Contains(t, string(native), "assistant")
					return
				}
				require.NotEqual(t, 200, w.Code, w.Body.String())
				require.Empty(t, f.native.snapshot())
			})
		}
	}
}
