package proxy

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestResponsesShutdownDrainsOnlyAcceptedTurn(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var unblock sync.Once
	resume := func() { unblock.Do(func() { close(release) }) }
	e, account, mock, db := siwcMultiRuntime(t, 8)
	account.SIWCTransport = "ws"
	var started sync.Once
	mock.transformEvent = func(event []byte) []byte {
		if gjson.GetBytes(event, "type").String() == "response.completed" {
			started.Do(func() { close(entered) })
			<-release
		}
		return event
	}
	defer resume()
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	cfg := e.store.GetPromptFilterConfig()
	cfg.Enabled = false
	cfg.Advanced.NewAPI.Enabled = false
	e.store.SetPromptFilterConfig(cfg)
	db.SetUsageMeteringEnabled(true)
	key, err := db.InsertAPIKey(t.Context(), "shutdown", "local-key")
	require.NoError(t, err)
	router := gin.New()
	router.GET("/v1/responses", func(c *gin.Context) {
		c.Set(contextAPIKeyID, key)
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: key})
		attachUpstreamTrace(c, e.store)
		h.ResponsesWebSocket(c)
	})
	server := httptest.NewServer(router)
	defer server.Close()
	url := "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/responses"
	dial := func() *websocket.Conn {
		c, _, err := websocket.DefaultDialer.Dial(url, nil)
		require.NoError(t, err)
		t.Cleanup(func() { c.Close() })
		require.NoError(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
		return c
	}
	idle, active := dial(), dial()
	frame := []byte(`{"type":"response.create","model":"gpt-6-astra","input":"local"}`)
	require.NoError(t, active.WriteMessage(websocket.TextMessage, frame))
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("request did not reach local upstream")
	}
	require.NoError(t, active.WriteMessage(websocket.TextMessage, frame))
	h.BeginWebSocketShutdown()
	goingAway := func(c *websocket.Conn) {
		_, _, err := c.ReadMessage()
		require.True(t, websocket.IsCloseError(err, websocket.CloseGoingAway), "got %v", err)
	}
	goingAway(idle)
	goingAway(dial())
	resume()
	ev := readResponsesWSTerminalEvent(t, active)
	require.Equal(t, "response.completed", gjson.GetBytes(ev, "type").String())
	require.EqualValues(t, 20, gjson.GetBytes(ev, "response.usage.input_tokens").Int())
	goingAway(active)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	require.NoError(t, h.WaitWebSocketShutdown(ctx))
	require.Len(t, mock.snapshot(), 1)
	db.FlushUsageLogs()
	meter, err := db.GetAccountUsageSinceByIDs(t.Context(), []int64{account.ID()}, time.Now().Add(-time.Hour))
	require.NoError(t, err)
	require.NotNil(t, meter[account.ID()])
	require.EqualValues(t, 1, meter[account.ID()].Requests)
	require.EqualValues(t, 23, meter[account.ID()].Tokens)
	h.downstreamWS.mu.Lock()
	defer h.downstreamWS.mu.Unlock()
	require.Empty(t, h.downstreamWS.sockets)
}
