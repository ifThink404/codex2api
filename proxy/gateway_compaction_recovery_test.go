package proxy

import (
	"bytes"
	"encoding/json"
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
)

func compactionRecoverySettings(t *testing.T, relaxed bool) {
	t.Helper()
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexForkAccountFallbackEnabled = relaxed
		s.CodexSessionFailoverPreserveInput = false
		return s
	})
}

func TestGatewayCompactionRecoveryDropsOnlyUnverifiableCheckpoints(t *testing.T) {
	for _, relaxed := range []bool{false, true} {
		for _, bad := range []string{"foreign_owner", "foreign_database", "unknown_version", "damaged", "missing_codec"} {
			t.Run(fmt.Sprintf("%t/%s", relaxed, bad), func(t *testing.T) {
				db := siwcCompactionTestCodec(t)
				valid, err := db.SealGatewayCompactionSummary("owner", "KEEP_VALID_SUMMARY")
				require.NoError(t, err)
				invalid, err := db.SealGatewayCompactionSummary("another-owner", "FOREIGN_PRIVATE_SUMMARY")
				require.NoError(t, err)
				var codec gatewayCompactionCodec = db
				switch bad {
				case "foreign_database":
					// File-backed test databases clone a schema template and its
					// secret; a fresh in-memory database gets an independent key.
					other, openErr := database.New("sqlite", ":memory:")
					require.NoError(t, openErr)
					t.Cleanup(func() { other.Close() })
					invalid, err = other.SealGatewayCompactionSummary("owner", "FOREIGN_PRIVATE_SUMMARY")
					require.NoError(t, err)
				case "unknown_version":
					invalid = "c2c:v2:unknown"
				case "damaged":
					invalid = "c2c:v1:broken"
				case "missing_codec":
					codec = nil
				}
				body := []byte(fmt.Sprintf(`{"input":[{"type":"compaction","encrypted_content":%q},{"type":"compaction_summary","encrypted_content":%q},{"type":"context_compaction","encrypted_content":"native-cipher"},{"type":"function_call_output","output":{"encrypted_content":"c2c:v1:BUSINESS_DATA","number":9007199254740993123}},{"role":"user","content":"CURRENT_TASK"}]}`, invalid, valid))
				original := bytes.Clone(body)
				items, err := siwcInputItems(body)
				require.NoError(t, err)
				out, changed, diagnostic, err := restoreGatewayCompactionItemsWithRecovery(codec, "owner", items, relaxed)
				require.Equal(t, original, body)
				if !relaxed {
					require.Error(t, err)
					require.False(t, changed)
					require.Equal(t, "rejected", diagnostic.Result)
					return
				}
				require.NoError(t, err)
				require.True(t, changed)
				encoded, err := json.Marshal(out)
				require.NoError(t, err)
				require.NotContains(t, string(encoded), invalid)
				require.NotContains(t, string(encoded), "FOREIGN_PRIVATE_SUMMARY")
				if bad != "missing_codec" {
					require.Contains(t, string(encoded), "KEEP_VALID_SUMMARY")
					require.Equal(t, 1, diagnostic.Restored)
					require.Equal(t, 1, diagnostic.Dropped)
				} else {
					require.Equal(t, 2, diagnostic.Dropped)
				}
				for _, keep := range []string{"CURRENT_TASK", "native-cipher", "BUSINESS_DATA", "9007199254740993123"} {
					require.Contains(t, string(encoded), keep)
				}
				audit, _ := json.Marshal(diagnostic)
				require.NotContains(t, string(audit), "PRIVATE")
				require.NotContains(t, string(audit), "CURRENT_TASK")
			})
		}
	}
}

func TestGatewayCompactionRecoveryPublicHTTP(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, endpoint := range []string{"/v1/responses", "/v1/responses/compact"} {
			for _, plaintext := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/plaintext=%t", mode, endpoint, plaintext), func(t *testing.T) {
					h, _, a, mock := siwcTestHandler(t)
					compactionRecoverySettings(t, true)
					a.SIWCTransport = mode
					if strings.HasSuffix(endpoint, "/compact") {
						mock.output = json.RawMessage(siwcTestCompactOutput)
					}
					state, err := h.db.SealGatewayCompactionSummary(responseCacheOwner(8), "OTHER_CALLER_SECRET")
					require.NoError(t, err)
					input := fmt.Sprintf(`[{"type":"compaction","encrypted_content":%q}]`, state)
					if plaintext {
						input = strings.TrimSuffix(input, "]") + `,{"role":"user","content":"CURRENT_TASK: calculate 1+1"}]`
					}
					body := fmt.Sprintf(`{"model":"gpt-6-astra","stream":false,"previous_response_id":"old-response","conversation":"old-conversation","client_metadata":{"x-codex-turn-state":"old-state"},"input":%s}`, input)
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
					c.Request.Header.Set(codexTurnStateHeader, "old-state")
					if strings.HasSuffix(endpoint, "/compact") {
						h.ResponsesCompact(c)
					} else {
						h.Responses(c)
					}
					if !plaintext {
						require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
						require.Equal(t, "invalid_compaction_state", gjson.GetBytes(w.Body.Bytes(), "error.code").String())
						require.Empty(t, mock.snapshot())
						return
					}
					require.Equal(t, 200, w.Code, w.Body.String())
					require.Len(t, mock.snapshot(), 1)
					wire := string(mock.snapshot()[0].Body)
					for _, removed := range []string{state, "OTHER_CALLER_SECRET", "old-response", "old-conversation", "old-state"} {
						require.NotContains(t, wire, removed)
					}
					if strings.HasSuffix(endpoint, "/compact") {
						require.Len(t, gjson.Get(wire, "input").Array(), 2)
						requireSWExplicitTrigger(t, mock.snapshot()[0].Body)
					} else {
						require.Len(t, gjson.Get(wire, "input").Array(), 1)
					}
					require.Equal(t, "CURRENT_TASK: calculate 1+1", gjson.Get(wire, "input.0.content").String())
					require.Equal(t, 1, usageRequestDiagnosticState(c).CompactionRecovery.Dropped)
				})
			}
		}
	}
}

func TestGatewayCompactionRecoveryPublicWebSocket(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			h, _, a, mock := siwcTestHandler(t)
			compactionRecoverySettings(t, true)
			a.SIWCTransport = mode
			router := gin.New()
			router.GET("/v1/responses", func(c *gin.Context) {
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				h.ResponsesWebSocket(c)
			})
			server := httptest.NewServer(router)
			defer server.Close()
			conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
			require.NoError(t, err)
			defer conn.Close()
			for i := range 2 {
				body := fmt.Sprintf(`{"type":"response.create","model":"gpt-6-astra","input":[{"type":"compaction","encrypted_content":"c2c:v2:unreadable"},{"role":"user","content":"TASK_%d"}]}`, i)
				require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(body)))
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
				for {
					_, event, err := conn.ReadMessage()
					require.NoError(t, err)
					kind := gjson.GetBytes(event, "type").String()
					require.NotEqual(t, "error", kind, string(event))
					if kind == "response.completed" {
						break
					}
				}
			}
			require.Len(t, mock.snapshot(), 2)
			for _, wire := range mock.snapshot() {
				require.NotContains(t, string(wire.Body), "c2c:v2:unreadable")
				require.Contains(t, string(wire.Body), "TASK_")
			}
		})
	}
}
