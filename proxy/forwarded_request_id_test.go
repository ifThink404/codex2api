package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestForwardedRequestIDCapturedWithoutIdentitySignature(t *testing.T) {
	for _, header := range []string{"X-NewAPI-Request-ID", "X-Request-ID", "Request-ID", "X-Oneapi-Request-Id"} {
		t.Run(header, func(t *testing.T) {
			const forwarded = "bf885d6a-ebbb-40e9-b6ef-f7467fa8ec70"
			h := newServiceErrorTestHandler(t)
			router := gin.New()
			router.Use(h.ServiceErrorMiddleware())
			router.POST("/v1/responses", func(c *gin.Context) {
				captureUsageRequestIngress(c, nil)
				state := usageRequestDiagnosticState(c)
				require.Equal(t, forwarded, state.NewAPIRequestID)
				input := &database.UsageLogInput{RequestID: "existing-round", StatusCode: 400}
				populateUpstreamTrace(c, input)
				require.Equal(t, forwarded, input.NewAPIRequestID)
				require.Equal(t, "existing-round", input.RequestID, "correlation must not replace a gateway request ID")
				c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_parameter", "message": "test validation"}})
			})
			request := httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			request.Header.Set(header, forwarded)
			router.ServeHTTP(httptest.NewRecorder(), request)
			page := serviceErrorTestPage(t, h)
			require.Len(t, page.Items, 1)
			require.Equal(t, forwarded, page.Items[0].NewAPIRequestID)
			require.False(t, page.Items[0].NewAPIIdentityVerified)
			require.Empty(t, page.Items[0].NewAPIUserID)
		})
	}
}

func TestForwardedRequestIDHeaderPrecedenceAndPrivacy(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Request.Header.Set("X-NewAPI-Request-ID", "202610130635012810491208268d9d6FG35k2JD")
	c.Request.Header.Set("X-Request-ID", "bf885d6a-ebbb-40e9-b6ef-f7467fa8ec70")
	require.Equal(t, c.GetHeader("X-NewAPI-Request-ID"), forwardedRequestID(c))
	c.Request.Header.Set("X-NewAPI-Request-ID", "sk-sensitive-do-not-log")
	require.NotContains(t, forwardedRequestID(c), "sk-sensitive")
	c.Request.Header.Del("X-NewAPI-Request-ID")
	c.Request.Header.Del("X-Request-ID")
	require.Empty(t, forwardedRequestID(c))
}
