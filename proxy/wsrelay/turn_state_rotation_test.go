package wsrelay

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestTurnStateRotationWithRealWebsocketUpstream(t *testing.T) {
	for _, native := range []bool{false, true} {
		t.Run(map[bool]string{false: "http_client", true: "websocket_client"}[native], func(t *testing.T) {
			oldRuntime, oldResin, oldExecutor := proxy.CurrentRuntimeSettings(), proxy.GetResinConfig(), proxy.WebsocketExecuteFunc
			t.Cleanup(func() {
				proxy.ApplyRuntimeSettings(oldRuntime)
				proxy.SetResinConfig(oldResin)
				proxy.WebsocketExecuteFunc = oldExecutor
			})
			t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
			settings := proxy.DefaultRuntimeSettings()
			settings.CodexForceWebsocket = true
			settings.CodexSessionFailoverEnabled = true
			proxy.ApplyRuntimeSettings(settings)
			db, err := database.New("sqlite", filepath.Join(t.TempDir(), "rotation.db"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.Close() })
			memory := cache.NewMemory(100)
			t.Cleanup(func() { _ = memory.Close() })
			store := auth.NewStore(nil, memory, nil)
			store.SetMaxRetries(0)
			store.SetMaxRateLimitRetries(0)
			t.Cleanup(store.Stop)
			account := &auth.Account{DBID: 1695, AccountID: "661373c1-f1a9-4ca9-8682-a0594b30c36c", AccessToken: "fixture-token", Status: auth.StatusReady, Models: []string{"gpt-5.6-sol"}, CodexFingerprintMode: auth.CodexFingerprintModeDevice}
			store.AddAccount(account)
			handler := proxy.NewHandler(store, db, nil, nil)
			handler.SetRuntimeCache(memory)
			seen := make(chan string, 16)
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer conn.Close()
				for {
					_, body, err := conn.ReadMessage()
					if err != nil {
						return
					}
					call := calls.Add(1)
					state := gjson.GetBytes(body, "client_metadata.x-codex-turn-state").String()
					seen <- state
					if call >= 3 && state == "upstream-state-a" {
						_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"error","status":400,"error":{"code":"invalid_turn_state","type":"invalid_request_error","message":"Fixture: old state retired"}}`))
						continue
					}
					next := "upstream-state-b"
					if call == 1 {
						next = "upstream-state-a"
					}
					metadata := fmt.Sprintf(`{"type":"codex.response.metadata","headers":{"x-codex-turn-state":%q}}`, next)
					if err := conn.WriteMessage(websocket.TextMessage, []byte(metadata)); err != nil {
						return
					}
					completed := fmt.Sprintf(`{"type":"response.completed","response":{"id":"resp-rotation-%d","status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":1}}}`, call)
					if err := conn.WriteMessage(websocket.TextMessage, []byte(completed)); err != nil {
						return
					}
				}
			}))
			t.Cleanup(upstream.Close)
			proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: upstream.URL, PlatformName: "rotation-fixture"})
			manager := NewManager()
			t.Cleanup(manager.Stop)
			executor := NewExecutorWithManager(manager)
			proxy.WebsocketExecuteFunc = func(ctx context.Context, a *auth.Account, body []byte, session, proxyURL, key string, config *proxy.DeviceProfileConfig, headers http.Header, pool string) (*http.Response, error) {
				response, err := executor.ExecuteRequestViaWebsocket(ctx, a, body, session, proxyURL, key, config, headers, pool)
				if err != nil {
					return nil, err
				}
				return websocketResponseToHTTP(ctx, response, http.StatusOK, nil), nil
			}
			var client *websocket.Conn
			if native {
				engine := gin.New()
				engine.GET("/v1/responses", handler.ResponsesWebSocket)
				frontend := httptest.NewServer(engine)
				t.Cleanup(frontend.Close)
				client, _, err = websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(frontend.URL, "http")+"/v1/responses", http.Header{"Authorization": {"Bearer test-user-key"}})
				require.NoError(t, err)
				t.Cleanup(func() { _ = client.Close() })
			}
			root, turn := uuid.Must(uuid.NewV7()).String(), uuid.Must(uuid.NewV7()).String()
			body := []byte(fmt.Sprintf(`{"model":"gpt-5.6-sol","stream":true,"input":"Full plaintext conversation","client_metadata":{"session_id":%q,"thread_id":%q,"x-codex-turn-metadata":{"session_id":%q,"thread_id":%q,"turn_id":%q,"thread_source":"user","request_kind":"turn","window_id":%q,"window_number":0}}}`, root, root, root, root, turn, root+":0"))
			var firstAlias string
			var sent []string
			for step := 0; step < 4; step++ {
				var returned string
				if native {
					request, err := sjson.SetBytes(body, "type", "response.create")
					require.NoError(t, err)
					if firstAlias != "" {
						request, err = sjson.SetBytes(request, "client_metadata.x-codex-turn-state", firstAlias)
						require.NoError(t, err)
					}
					require.NoError(t, client.SetReadDeadline(time.Now().Add(10*time.Second)))
					require.NoError(t, client.WriteMessage(websocket.TextMessage, request))
					for {
						_, event, err := client.ReadMessage()
						require.NoError(t, err)
						kind := gjson.GetBytes(event, "type").String()
						require.NotEqual(t, "error", kind, string(event))
						require.NotEqual(t, "response.failed", kind, string(event))
						require.NotContains(t, string(event), "upstream-state-")
						if kind == "codex.response.metadata" {
							returned = gjson.GetBytes(event, "headers.x-codex-turn-state").String()
						}
						if kind == "response.completed" {
							break
						}
					}
				} else {
					writer := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(writer)
					c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
					c.Request.Header.Set("Authorization", "Bearer test-user-key")
					c.Request.Header.Set("X-Codex-Turn-Metadata", gjson.GetBytes(body, "client_metadata.x-codex-turn-metadata").Raw)
					if firstAlias != "" {
						c.Request.Header.Set("X-Codex-Turn-State", firstAlias)
					}
					handler.Responses(c)
					require.Equal(t, 200, writer.Code, writer.Body.String())
					require.Contains(t, writer.Body.String(), "response.completed")
					require.NotContains(t, writer.Body.String(), "upstream-state-")
					returned = writer.Result().Header.Get("X-Codex-Turn-State")
				}
				require.True(t, db.IsManagedCodexTurnStateAlias(returned))
				if firstAlias == "" {
					firstAlias = returned
				} else {
					require.Equal(t, firstAlias, returned)
				}
				select {
				case value := <-seen:
					sent = append(sent, value)
				case <-time.After(time.Second):
					t.Fatal("missing upstream frame")
				}
			}
			require.Equal(t, []string{"", "upstream-state-a", "upstream-state-b", "upstream-state-b"}, sent)
			require.EqualValues(t, 4, calls.Load(), "no additional upstream probes or retries")
		})
	}
}
