package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSIWCUsageTransportUsesFinalAttemptWithoutRequestDiagnostics(t *testing.T) {
	for _, row := range []struct {
		name, diagnostic string
		initial, want    bool
	}{
		{"fallback_http", `{"transport":"http","siwc":{"transport":"http","fallback":"ws_payload_size","websocket":{"handshake_status":101}}}`, true, false},
		{"actual_ws", `{"transport":"websocket","siwc":{"transport":"websocket"}}`, false, true},
		{"native_unchanged", `{"transport":"http"}`, true, true},
		{"not_started", `{"siwc":{"transport":"not_started"}}`, false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			input := &database.UsageLogInput{ViaWebsocket: row.initial, UpstreamDiagnostics: row.diagnostic}
			populateSIWCUsageTransport(input)
			require.Equal(t, row.want, input.ViaWebsocket)
			require.Empty(t, input.RequestDiagnostics)
		})
	}
}

func TestSIWCUsageTransportPersistsActualUpstreamAcrossIngress(t *testing.T) {
	for _, mode := range []string{"auto", "http", "ws"} {
		for _, ingress := range []string{"responses", "chat", "downstream_ws"} {
			t.Run(mode+"/"+ingress, func(t *testing.T) {
				h, e, a, mock := siwcTestHandler(t)
				a.SIWCTransport = mode
				if mode == "auto" {
					e.maxPayload = 128
				}
				body := siwcTestBody("", strings.Repeat("large-history ", 80))
				setup := func(c *gin.Context) {
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					attachUpstreamTrace(c, h.store)
				}
				if ingress == "downstream_ws" {
					router := gin.New()
					router.GET("/v1/responses", func(c *gin.Context) { setup(c); h.ResponsesWebSocket(c) })
					server := httptest.NewServer(router)
					defer server.Close()
					conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
					require.NoError(t, err)
					defer conn.Close()
					frame, err := sjson.Set(body, "type", "response.create")
					require.NoError(t, err)
					require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(frame)))
					require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
					for {
						_, event, err := conn.ReadMessage()
						require.NoError(t, err)
						require.NotEqual(t, "error", gjson.GetBytes(event, "type").String(), string(event))
						if gjson.GetBytes(event, "type").String() == "response.completed" {
							break
						}
					}
				} else {
					path := "/v1/responses"
					if ingress == "chat" {
						path = "/v1/chat/completions"
						body = fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"messages":[{"role":"user","content":%q}]}`, strings.Repeat("large-history ", 80))
					}
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
					setup(c)
					if ingress == "chat" {
						h.ChatCompletions(c)
					} else {
						h.Responses(c)
					}
					require.Equal(t, 200, w.Code, w.Body.String())
				}
				var saved *database.UsageLog
				require.Eventually(t, func() bool {
					h.db.FlushUsageLogs()
					logs, err := h.db.ListRecentUsageLogs(t.Context(), 10)
					if err != nil || len(logs) == 0 {
						return false
					}
					saved = logs[0]
					return true
				}, 3*time.Second, 10*time.Millisecond)
				want := mode == "ws"
				require.Equal(t, want, saved.ViaWebsocket, "the downstream protocol and preferred auto route must not label the actual HTTP attempt as WS")
				require.Len(t, mock.snapshot(), 1)
				wire := mock.snapshot()[0]
				require.Equal(t, want, wire.Transport == "ws")
			})
		}
	}
}
