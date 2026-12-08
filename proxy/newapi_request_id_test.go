package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestNewAPIRequestIDMatchesGatewayTrace(t *testing.T) {
	h := newServiceErrorTestHandler(t)
	r := gin.New()
	r.Use(h.ServiceErrorMiddleware(), security.RequestSizeLimiter(8))
	r.POST("/v1/responses", func(c *gin.Context) {
		id := snapshotUpstreamTrace(c.Request.Context()).RequestID
		require.Equal(t, id, c.Writer.Header().Get("X-Oneapi-Request-Id"))
		c.Header("Content-Type", "text/event-stream")
		c.Writer.WriteHeader(200)
		c.Writer.Flush()
		_, _ = c.Writer.Write([]byte("data: [DONE]\n\n"))
	})
	for _, body := range []string{"{}", "larger than eight bytes"} {
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
		req.Header.Set("X-Oneapi-Request-Id", "client-cannot-choose-gateway-id")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		id := w.Header().Get("X-Oneapi-Request-Id")
		require.NotEmpty(t, id)
		require.NotEqual(t, "client-cannot-choose-gateway-id", id)
		require.Equal(t, w.Header().Get("X-Codex2API-Request-ID"), id)
		if len(body) > 8 {
			require.Equal(t, 413, w.Code)
			page := serviceErrorTestPage(t, h)
			require.Len(t, page.Items, 1)
			require.Equal(t, id, page.Items[0].RequestID)
		} else {
			require.Equal(t, 200, w.Code)
		}
	}
	// Upstream headers/trailers may not overwrite the gateway-owned alias.
	headers := rawRelayResponseHeaders(http.Header{"X-Oneapi-Request-Id": {"foreign"}, "X-Codex2api-Request-Id": {"foreign"}})
	require.Empty(t, headers.Get("X-Oneapi-Request-Id"))
	require.Empty(t, headers.Get("X-Codex2API-Request-ID"))
}
