package proxy

import (
	"bytes"
	"context"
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
	"github.com/tidwall/sjson"
)

func siwcTestHandler(t testing.TB) (*Handler, *siwcExecutor, *auth.Account, *siwcMock) {
	h := newWindowAuthorizationHandler(t)
	for i := 1; i <= 7; i++ {
		_, err := h.db.InsertAPIKey(context.Background(), fmt.Sprintf("siwc-test-%d", i), fmt.Sprintf("sk-siwc-test-%d", i))
		require.NoError(t, err)
	}
	config := h.store.GetPromptFilterConfig()
	config.Enabled = false
	config.Advanced.NewAPI.Enabled = false
	h.store.SetPromptFilterConfig(config)
	e, a, m := siwcTestRuntime(t)
	e.compactionCodec = h.db
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	h.store.AddAccount(a)
	return h, e, a, m
}

func TestSIWCHandlerResponsesAndChat(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, chat := range []bool{false, true} {
			t.Run(fmt.Sprintf("stream=%t/chat=%t", stream, chat), func(t *testing.T) {
				h, _, a, m := siwcTestHandler(t)
				endpoint := "/v1/responses"
				body := fmt.Sprintf(`{"model":"gpt-6-astra","input":"hello","stream":%t}`, stream)
				if chat {
					endpoint = "/v1/chat/completions"
					body = fmt.Sprintf(`{"model":"gpt-6-astra","messages":[{"role":"user","content":"hello"}],"stream":%t}`, stream)
				}
				recorder := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(recorder)
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
				if chat {
					h.ChatCompletions(c)
				} else {
					h.Responses(c)
				}
				require.Equal(t, 200, recorder.Code, recorder.Body.String())
				require.Contains(t, recorder.Body.String(), "ok")
				require.Len(t, m.snapshot(), 1)
				require.NotContains(t, recorder.Body.String(), "private-account")
				require.Zero(t, a.ActiveRequests)
				if !stream {
					require.True(t, gjson.ValidBytes(recorder.Body.Bytes()), recorder.Body.String())
				}
			})
		}
	}
}

func TestSIWCSolNoneEffortDefaultsLowAcrossPublicAPIs(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, chat := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/chat=%t", mode, chat), func(t *testing.T) {
				h, _, a, mock := siwcTestHandler(t)
				a.SIWCTransport = mode
				a.Models = []string{"gpt-6.1-sol"}
				endpoint := "/v1/responses"
				body := `{"model":"gpt-6.1-sol","input":"hello","reasoning":{"effort":"none"},"stream":true}`
				if chat {
					endpoint = "/v1/chat/completions"
					body = `{"model":"gpt-6.1-sol","messages":[{"role":"user","content":"hello"}],"reasoning_effort":"none","stream":true}`
				}
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
				attachUpstreamTrace(c, h.store)
				if chat {
					h.ChatCompletions(c)
				} else {
					h.Responses(c)
				}
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				requests := mock.snapshot()
				require.Len(t, requests, 1, "normalize before sending, without retry")
				require.Equal(t, "low", gjson.GetBytes(requests[0].Body, "reasoning.effort").String())
				diag := snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC
				require.NotNil(t, diag)
				require.Equal(t, "none", diag.Adaptation.ReasoningEffortOriginal)
				require.Equal(t, "low", diag.Adaptation.ReasoningEffortEffective)
			})
		}
	}
}

func TestSIWCSafetyBufferingCreatedAcrossHTTPWSAndPublicAPIs(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, stream := range []bool{false, true} {
			for _, chat := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/stream=%v/chat=%v", mode, stream, chat), func(t *testing.T) {
					h, _, a, m := siwcTestHandler(t)
					a.SIWCTransport = mode
					m.transformEvent = func(event []byte) []byte {
						if gjson.GetBytes(event, "type").String() == "response.created" {
							event, _ = sjson.SetBytes(event, "safety_buffering", false)
						}
						return event
					}
					endpoint := "/v1/responses"
					body := fmt.Sprintf(`{"model":"gpt-6-astra","input":"hello","stream":%t}`, stream)
					if chat {
						endpoint = "/v1/chat/completions"
						body = fmt.Sprintf(`{"model":"gpt-6-astra","messages":[{"role":"user","content":"hello"}],"stream":%t}`, stream)
					}
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
					attachUpstreamTrace(c, h.store)
					if chat {
						h.ChatCompletions(c)
					} else {
						h.Responses(c)
					}
					require.Equal(t, 200, w.Code, w.Body.String())
					input := &database.UsageLogInput{AccountID: a.ID()}
					populateUpstreamTrace(c, input)
					require.Equal(t, "false", input.SafetyBufferingStatus)
				})
			}
		}
	}
}

func TestSIWCHandlerHTTPPreviousIDKeepsOwner(t *testing.T) {
	h, _, a, m := siwcTestHandler(t)
	a.SIWCTransport = "http"
	previous := ""
	for i := 0; i < 2; i++ {
		body := siwcTestBody(previous, "step")
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
		h.Responses(c)
		require.Equal(t, 200, w.Code, w.Body.String())
		for _, line := range strings.Split(w.Body.String(), "\n") {
			if strings.HasPrefix(line, "data: ") {
				event := []byte(strings.TrimPrefix(line, "data: "))
				if gjson.GetBytes(event, "type").String() == "response.completed" {
					previous = gjson.GetBytes(event, "response.id").String()
				}
			}
		}
		require.NotEmpty(t, previous)
	}
	seen := m.snapshot()
	require.Len(t, seen, 2)
	require.Len(t, gjson.GetBytes(seen[1].Body, "input").Array(), 3)
}

func TestSIWCHandlerDownstreamWebsocketTwoRounds(t *testing.T) {
	h, _, a, m := siwcTestHandler(t)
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
	previous := ""
	for i := 0; i < 2; i++ {
		body := []byte(siwcTestBody(previous, "step"))
		body = bytes.Replace(body, []byte(`"stream":true`), []byte(`"type":"response.create"`), 1)
		require.NoError(t, conn.WriteMessage(websocket.TextMessage, body))
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		for {
			_, b, err := conn.ReadMessage()
			require.NoError(t, err)
			require.NotEqual(t, "error", gjson.GetBytes(b, "type").String(), string(b))
			if gjson.GetBytes(b, "type").String() == "response.completed" {
				previous = gjson.GetBytes(b, "response.id").String()
				break
			}
		}
	}
	seen := m.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, seen[0].Connection, seen[1].Connection)
	require.Len(t, gjson.GetBytes(seen[1].Body, "input").Array(), 1)
	require.Eventually(t, func() bool { return atomic.LoadInt64(&a.ActiveRequests) == 0 }, time.Second, 10*time.Millisecond)
}

func TestSIWCLiveContinuationSurvivesLocalCacheEviction(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	owner := t.Name()
	first := siwcTestCall(t, e, a, owner, siwcTestBody("", "hello"))
	respCache.mu.Lock()
	respCache.removeEntryLocked(respCache.store[responseCacheStoreKey(siwcHistoryOwner(owner), first)], responseCacheRemovalByteEviction)
	respCache.mu.Unlock()
	next := siwcTestCall(t, e, a, owner, siwcTestBody(first, "followup"))
	require.Len(t, m.snapshot(), 2)
	require.Len(t, gjson.GetBytes(m.snapshot()[1].Body, "input").Array(), 1)
	require.NotEqual(t, responseCacheLookupHit, getResponseCacheForReplay(siwcHistoryOwner(owner), next).Kind, "a delta is not complete replay history")
	a.SIWCTransport = "http"
	siwcTestCall(t, e, a, owner, siwcTestBody(next, "again"))
	require.Len(t, m.snapshot(), 3)
	require.NotContains(t, string(m.snapshot()[2].Body), "previous_response_id")
	require.Contains(t, string(m.snapshot()[2].Body), "again")
	require.Contains(t, string(m.snapshot()[2].Body), "Earlier conversation history is unavailable")
}
