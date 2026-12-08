package wsrelay

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const nativeCompletedFrame = `{"type":"response.completed","response":{"id":"resp_native","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":1,"output_tokens":1}}}`

func nativePoolHandler(t *testing.T, server *httptest.Server, settings proxy.RuntimeSettings) (*proxy.Handler, *auth.Store, *auth.Account) {
	t.Helper()
	t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	previous, resin, executor := proxy.CurrentRuntimeSettings(), proxy.GetResinConfig(), proxy.WebsocketExecuteFunc
	t.Cleanup(func() {
		proxy.ApplyRuntimeSettings(previous)
		proxy.SetResinConfig(resin)
		proxy.WebsocketExecuteFunc = executor
	})
	proxy.ApplyRuntimeSettings(settings)
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: server.URL, PlatformName: "pool-health"})
	proxy.WebsocketExecuteFunc = ExecuteRequestWebsocket
	s := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	t.Cleanup(s.Stop)
	s.SetRetryIntervalMS(0)
	s.SetTransportRetryPolicy("rotate")
	parent := &auth.Account{DBID: 4321, AccountID: "native-a", AccessToken: "upstream-a", PlanType: "pro"}
	s.AddAccount(parent)
	h := proxy.NewHandler(s, nil, &config.Config{AllowAnonymousV1: true}, nil)
	return h, s, parent
}

func TestNativeChatCacheNamespaceOnHTTPAndWebSocket(t *testing.T) {
	type observation struct {
		ws  bool
		key string
	}
	seen := make(chan observation, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if websocket.IsWebSocketUpgrade(r) {
			conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			for {
				_, frame, err := conn.ReadMessage()
				if err != nil {
					return
				}
				seen <- observation{true, gjson.GetBytes(frame, "prompt_cache_key").Str}
				if err := conn.WriteMessage(websocket.TextMessage, []byte(nativeCompletedFrame)); err != nil {
					return
				}
			}
		}
		body, _ := io.ReadAll(r.Body)
		seen <- observation{false, gjson.GetBytes(body, "prompt_cache_key").Str}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "data: %s\n\n", nativeCompletedFrame)
	}))
	t.Cleanup(server.Close)
	settings := proxy.DefaultRuntimeSettings()
	h, _, _ := nativePoolHandler(t, server, settings)
	sessionID := proxy.NewUpstreamSessionUUID()
	keys := map[string]string{}
	for _, ws := range []bool{false, true} {
		settings.CodexForceWebsocket = ws
		proxy.ApplyRuntimeSettings(settings)
		for _, key := range []string{"guardian:root", "guardian-v2:root", "guardian:root"} {
			req := fmt.Sprintf(`{"model":"gpt-5.5","prompt_cache_key":%q,"messages":[{"role":"user","content":"hello"}]}`, key)
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			c.Request = httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/chat/completions", strings.NewReader(req))
			c.Request.Header.Set("Session-Id", sessionID)
			c.Request.Header.Set("Authorization", "Bearer fixture-caller")
			h.ChatCompletions(c)
			cancel()
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Len(t, seen, 1)
			obs := <-seen
			require.Equal(t, ws, obs.ws)
			require.NotEmpty(t, obs.key)
			if previous, ok := keys[key]; ok {
				require.Equal(t, previous, obs.key)
			}
			keys[key] = obs.key
		}
		require.NotEqual(t, keys["guardian:root"], keys["guardian-v2:root"])
	}
}

func TestNativeResponsesWebSocketHandshakeAccountHealth(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		status                      int
		body                        string
		challenge, policy, disabled bool
	}{
		{"Cloudflare", 403, "<html>Challenge</html>", true, false, false},
		{"unusual activity", 403, `{"error":{"code":"unusual_activity"}}`, false, false, false},
		{"account deactivated", 403, `{"error":{"code":"account_deactivated"}}`, false, false, true},
		{"missing scope", 401, `{"error":{"code":"missing_scope"}}`, false, false, false},
		{"invalid parent", 401, `{"error":{"code":"invalid_token"}}`, false, false, true},
		{"server status policy", 500, `{"error":{"code":"bio_policy"}}`, false, true, false},
		{"forbidden policy", 403, `{"error":{"code":"content_policy_violation"}}`, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tokens := make(chan string, 8)
			var sends atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tokens <- r.Header.Get("Authorization")
				if sends.Add(1) > 1 {
					conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
					if err != nil {
						return
					}
					defer conn.Close()
					if _, _, err = conn.ReadMessage(); err == nil {
						_ = conn.WriteMessage(websocket.TextMessage, []byte(nativeCompletedFrame))
					}
					return
				}
				if tc.challenge {
					w.Header().Set("Cf-Mitigated", "challenge")
				}
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			t.Cleanup(server.Close)
			settings := proxy.DefaultRuntimeSettings()
			settings.CodexWSSilentRetry = !tc.disabled
			settings.CodexWSSilentRetries = 2
			settings.UnknownAccountErrorProtectionDisabled = true
			settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{Enabled: !tc.disabled, CatchAll: true}
			h, store, owner := nativePoolHandler(t, server, settings)
			second := &auth.Account{DBID: 4322, AccountID: "native-b", AccessToken: "upstream-b", PlanType: "pro"}
			store.AddAccount(second)
			store.SetAutoCleanUnauthorized(false)
			sessionID := proxy.NewUpstreamSessionUUID()
			store.BindSessionAffinity(sessionID, owner, "")
			tier := owner.GetHealthTier()
			router := gin.New()
			router.GET("/v1/responses", h.ResponsesWebSocket)
			front := httptest.NewServer(router)
			t.Cleanup(front.Close)
			conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(front.URL, "http")+"/v1/responses", http.Header{"Session-Id": {sessionID}})
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(6*time.Second)))
			require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"gpt-5.5","input":"hello"}`)))
			_, frame, err := conn.ReadMessage()
			require.NoError(t, err)
			require.Equal(t, "error", gjson.GetBytes(frame, "type").Str, string(frame))
			if tc.policy {
				_, _, err = conn.ReadMessage()
				require.True(t, websocket.IsCloseError(err, websocket.ClosePolicyViolation), "%v", err)
			}
			require.EqualValues(t, 1, sends.Load())
			require.Len(t, tokens, 1)
			require.Equal(t, "Bearer upstream-a", <-tokens)
			require.Zero(t, second.FailureStreak)
			pick := store.NextExcluding(0, map[int64]bool{second.ID(): true})
			if pick != nil {
				store.Release(pick)
			}
			require.Equal(t, tc.disabled, pick == nil)
			id, bound := store.SessionAffinityAccountID(sessionID)
			if tc.disabled {
				require.False(t, bound)
				if tc.status == 401 {
					require.Equal(t, string(auth.HealthTierBanned), owner.GetHealthTier())
				} else {
					require.Equal(t, "error", owner.RuntimeStatus())
				}
			} else {
				require.True(t, bound)
				require.Equal(t, owner.ID(), id)
				require.Equal(t, tier, owner.GetHealthTier())
				require.Zero(t, owner.FailureStreak)
				require.True(t, owner.LastFailureAt.IsZero())
				require.Empty(t, owner.GetCooldownReason())
			}
		})
	}
}

func TestNativeWebSocketErrorFrameRetainsPolicyAndModelEvidence(t *testing.T) {
	for _, frame := range []string{
		`{"type":"error","status":500,"code":"content_policy_violation","model":"gpt-5.5"}`,
		`{"type":"error","status":500,"error":{"message":"blocked"},"codex_error_info":"bio_policy","model":"gpt-5.5"}`,
	} {
		event, ok := (&WsResponse{}).buildErrorEvent([]byte(frame))
		require.True(t, ok)
		require.True(t, proxy.IsUpstreamPolicyRefusal(event), string(event))
		require.Equal(t, "gpt-5.5", gjson.GetBytes(event, "model").Str)
	}
	partial, ok := (&WsResponse{}).buildErrorEvent([]byte(`{"type":"error","status":402,"error":{"code":"deactivated_workspace"},"extra":`))
	require.True(t, ok)
	require.False(t, proxy.IsDeactivatedWorkspaceError(partial))
	require.Equal(t, "upstream_protocol_error", gjson.GetBytes(partial, "response.error.code").Str)
}
