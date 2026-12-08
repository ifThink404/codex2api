package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestServiceErrorPreservesUsageSessionPrefix(t *testing.T) {
	h := newServiceErrorTestHandler(t)
	router := gin.New()
	router.Use(h.ServiceErrorMiddleware())
	router.POST("/v1/responses", h.APIKeyAuthMiddleware(), func(c *gin.Context) {
		captureUsageRequestIngress(c, []byte(`{"model":"test","input":"hello"}`))
		api.SendErrorWithStatus(c, api.NewAPIError("session_connection_busy", "Conversation is busy", api.ErrorTypeInvalidRequest), 409)
	})
	r := httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	r.Header.Set("Session-Id", "01a13916-776a-73c1-bcab-e20406d27b92")
	r.Header.Set("Thread-Id", "01a0ee37-2b63-7f60-945d-d44cc80e8d50")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	require.Equal(t, 409, w.Code)
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 1)
	require.Equal(t, "01a13916", page.Items[0].SessionIDPrefix)
	require.Equal(t, r.Header.Get("Thread-Id"), page.Items[0].ThreadID)
}
