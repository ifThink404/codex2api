package proxy

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	ws "github.com/coder/websocket"
	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestSIWCAutoOversizedPayloadAbove15MiBFallsBackToHTTP(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	require.Equal(t, 15<<20, e.wsPayloadLimit(), "default siwc_ws_max_payload_mib is 15")
	// Exceeds siwc_ws_max_payload_mib=15 while well inside the 64 MiB ingress limit.
	body := siwcTestBody("", strings.Repeat("x", 16<<20))
	require.Greater(t, len(body), 15<<20)
	id := siwcTestCall(t, e, a, t.Name(), body)
	require.NotEmpty(t, id)
	seen := mock.snapshot()
	require.Len(t, seen, 1)
	require.Equal(t, "http", seen[0].Transport, "payload above siwc_ws_max_payload_mib must use HTTP")
	require.Zero(t, mock.handshakes.Load(), "oversized fallback must not dial WS")
}

func TestSIWCWSPinnedMessageTooBigFallsBackToHTTP(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "ws"
	mock.closeBeforeEvents.Store(int64(ws.StatusMessageTooBig))
	id := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "upstream rejects WS frame size"))
	require.NotEmpty(t, id)
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, "ws", seen[0].Transport)
	require.Equal(t, "http", seen[1].Transport, "1009 must fall back to HTTP even when the account is pinned to WS")
}

func TestServiceError413RecordsContentLengthAndAPIKey(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := newServiceErrorTestHandler(t)
	keyID, err := h.db.InsertAPIKey(t.Context(), "plus", "sk-test-413-attribution")
	require.NoError(t, err)

	const limit = 1024
	router := gin.New()
	router.Use(h.ServiceErrorMiddleware(), security.RequestSizeLimiter(limit))
	router.POST("/v1/responses", func(c *gin.Context) { c.Status(http.StatusOK) })

	payload := strings.Repeat("a", limit*3)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-test-413-attribution")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusRequestEntityTooLarge, w.Code)

	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 1)
	event := page.Items[0]
	require.Equal(t, http.StatusRequestEntityTooLarge, event.StatusCode)
	require.Equal(t, "request_too_large", event.Code)
	require.Equal(t, keyID, event.APIKeyID)
	require.Equal(t, "plus", event.APIKeyName)
	require.Equal(t, strconv.Itoa(len(payload)), event.ClientInfo["request_body.content_length"])
	require.Equal(t, strconv.Itoa(limit), event.ClientInfo["request_body.limit_bytes"])
}
