package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// A user fork has its own thread and window; its lineage points to its direct
// source. Side chats and background agents have different wire semantics.
func TestUserForkFourGenerationsThroughResponses(t *testing.T) {
	for _, provider := range []string{"native", "sw"} {
		for _, shape := range []string{"siblings", "chain"} {
			for _, down := range []string{"http", "ws"} {
				t.Run(provider+"/"+shape+"/"+down, func(t *testing.T) {
					saved := CurrentRuntimeSettings()
					t.Cleanup(func() { ApplyRuntimeSettings(saved) })
					settings := DefaultRuntimeSettings()
					settings.CodexForkAccountFallbackEnabled = true
					settings.CodexForceWebsocket = false
					settings.SIWCForwardMode = database.SIWCForwardStateless
					ApplyRuntimeSettings(settings)
					var h *Handler
					var a *auth.Account
					var hits atomic.Int32
					keyID := int64(7) // seeded by siwcTestHandler
					if provider == "sw" {
						var mock *siwcMock
						h, _, a, mock = siwcTestHandler(t)
						a.SIWCTransport = "http"
						t.Cleanup(func() { require.Len(t, mock.snapshot(), 5) })
					} else {
						h = newWindowAuthorizationHandler(t)
						var err error
						keyID, err = h.db.InsertAPIKey(t.Context(), "fork regression", "sk-fork-regression")
						require.NoError(t, err)
						a = &auth.Account{DBID: 1695, AccountID: accountIdentitySampleAccount, AccessToken: "local-test", PlanType: "pro", Status: auth.StatusReady, Models: []string{"gpt-6-astra"}}
						h.store.AddAccount(a)
						t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
						server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							_, _ = io.Copy(io.Discard, r.Body)
							hits.Add(1)
							w.Header().Set("Content-Type", "text/event-stream")
							stickyFailureSuccess(w)
						}))
						t.Cleanup(server.Close)
						prior := GetResinConfig()
						t.Cleanup(func() { SetResinConfig(prior) })
						SetResinConfig(&ResinConfig{BaseURL: server.URL, PlatformName: "fork-local"})
					}
					policy := h.store.GetPromptFilterConfig()
					policy.Enabled = false
					policy.Advanced.NewAPI.Enabled = false
					policy.Advanced.Risk.SessionContinuityMode = "enforce"
					policy.Advanced.Risk.SessionCreationLimitEnabled = false
					h.store.SetPromptFilterConfig(policy)
					h.store.SetAffinityMode(auth.AffinityModeStrict)
					h.store.SetMaxConcurrency(12)
					h.store.SetSessionSlotBufferEnabled(true)
					h.store.SetSessionSlotBuffer(time.Minute)
					t.Cleanup(func() { h.store.SetSessionSlotBufferEnabled(false) })
					router := gin.New()
					router.Use(func(c *gin.Context) {
						c.Set(contextAPIKeyID, keyID)
						c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: keyID})
						c.Next()
					})
					router.GET("/v1/responses", h.ResponsesWebSocket)
					router.POST("/v1/responses", h.Responses)
					local := httptest.NewServer(router)
					t.Cleanup(local.Close)
					var root, parent string
					for turn := 0; turn <= 4; turn++ {
						key, err := uuid.NewV7()
						require.NoError(t, err)
						id := key.String()
						meta := map[string]any{"thread_id": id, "session_id": id, "window_id": id + ":0", "window_number": 0, "thread_source": "user", "request_kind": "turn"}
						if turn == 0 {
							root = id
						} else {
							meta["forked_from_thread_id"] = parent
						}
						body := map[string]any{"model": "gpt-6-astra", "stream": true, "input": "hello", "client_metadata": map[string]any{"x-codex-turn-metadata": meta}}
						wire, err := json.Marshal(body)
						require.NoError(t, err)
						if down == "http" {
							rec := httptest.NewRecorder()
							req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(wire))
							req.Header.Set("Content-Type", "application/json")
							req.Header.Set("Session-Id", id)
							req.Header.Set("Thread-Id", id)
							if turn > 0 {
								req.Header.Set("X-Codex-Forked-From-Thread-Id", parent)
							}
							router.ServeHTTP(rec, req)
							require.Equal(t, 200, rec.Code, "turn %d: %s", turn, rec.Body.String())
							require.Contains(t, rec.Body.String(), "response.completed", "turn %d", turn)
						} else {
							ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(local.URL, "http")+"/v1/responses", nil)
							require.NoError(t, err)
							t.Cleanup(func() { _ = ws.Close() })
							body["type"] = "response.create"
							require.NoError(t, ws.SetReadDeadline(time.Now().Add(6*time.Second)))
							require.NoError(t, ws.WriteJSON(body))
							for {
								_, event, err := ws.ReadMessage()
								require.NoError(t, err)
								kind := gjson.GetBytes(event, "type").String()
								require.NotContains(t, []string{"error", "response.failed"}, kind, "turn %d: %s", turn, event)
								if kind == "response.completed" {
									break
								}
							}
							_ = ws.Close()
						}
						if provider == "native" {
							row, found, err := h.db.ReadSessionContinuity(t.Context(), hashRiskIdentity(sessionAffinityKey(id, keyID)))
							require.NoError(t, err)
							require.True(t, found, "missing durable child at turn %d", turn)
							require.Equal(t, a.ID(), row.AccountID)
							require.Equal(t, id, row.ThreadID)
						}
						if shape == "chain" {
							parent = id
						} else {
							parent = root
						}
					}
					if provider == "native" {
						require.EqualValues(t, 5, hits.Load())
					}
					t.Log("root and four user forks completed")
				})
			}
		}
	}
}
