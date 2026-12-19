package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

func TestConnectionErrorAuditIndexedViewAndDedupe(t *testing.T) {
	h := newServiceErrorTestHandler(t)
	router := gin.New()
	router.Use(h.ServiceErrorMiddleware())
	codes := []string{"siwc_connection_queue_timeout", "upstream_connection_timeout", "upstream_connection_error", "session_connection_busy", "session_capacity_busy", "siwc_agent_unavailable"}
	for i, code := range codes {
		path := fmt.Sprintf("/v1/failure/%d", i)
		status := http.StatusServiceUnavailable
		if code == "upstream_connection_error" {
			status = http.StatusInternalServerError
		}
		router.POST(path, func(c *gin.Context) {
			ErrorToGinResponse(c, &Error{HTTPStatus: status, Code: code, Type: ErrorTypeServerError, Message: "execution resource unavailable"})
		})
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, path, nil))
		require.Equal(t, status, recorder.Code)
		require.NotContains(t, recorder.Body.String(), "siwc")
	}
	router.POST("/v1/invalid", func(c *gin.Context) {
		api.SendError(c, api.NewAPIError(api.ErrCodeInvalidParameter, "invalid model", api.ErrorTypeInvalidRequest))
	})
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/invalid", nil))
	all := serviceErrorTestPage(t, h)
	require.Len(t, all.Items, len(codes)+1)
	for _, grouped := range []bool{false, true} {
		page, err := h.db.ListServiceErrors(t.Context(), database.ServiceErrorFilter{Start: time.Now().Add(-time.Hour), End: time.Now().Add(time.Second), Stage: "connection", Grouped: grouped})
		require.NoError(t, err)
		require.Len(t, page.Items, len(codes))
		require.EqualValues(t, len(codes), page.Summary.Total)
		for _, item := range page.Items {
			require.Equal(t, "connection", item.Stage)
		}
	}
}

func TestConnectionErrorAuditWebSocketPreserves503(t *testing.T) {
	h := newServiceErrorTestHandler(t)
	router := gin.New()
	router.Use(h.ServiceErrorMiddleware())
	router.GET("/v1/responses", func(c *gin.Context) {
		conn, err := responsesWSUpgrader.Upgrade(c.Writer, c.Request, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = writeAuditedResponsesWSError(c, conn, api.NewAPIError("siwc_connection_queue_timeout", "SIWC connection timeout", api.ErrorTypeServer))
	})
	server := httptest.NewServer(router)
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
	require.NoError(t, err)
	defer conn.Close()
	_, body, err := conn.ReadMessage()
	require.NoError(t, err)
	require.NotContains(t, strings.ToLower(string(body)), "siwc")
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 1)
	require.Equal(t, 503, page.Items[0].StatusCode)
	require.Equal(t, "connection", page.Items[0].Stage)
	require.Equal(t, "websocket", page.Items[0].Transport)
}

func TestConnectionErrorAuditStreamRetainsConnectionStage(t *testing.T) {
	h := newServiceErrorTestHandler(t)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	attachUpstreamTrace(c, h.store)
	finish := h.beginServiceErrorAudit(c)
	c.Header("Content-Type", "text/event-stream")
	h.recordServiceErrorEvent(c, 503, api.NewAPIError("siwc_connection_queue_timeout", "timeout", api.ErrorTypeServer), &streamErrorRecord{statusSource: "final_usage", attempt: 1})
	finish()
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 1)
	require.Equal(t, "connection", page.Items[0].Stage)
	require.Equal(t, "sse", page.Items[0].Transport)
	require.Equal(t, "final_usage", page.Items[0].StatusSource)
}
