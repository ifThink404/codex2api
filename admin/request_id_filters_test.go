package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestRequestIDAndExactStatusAdminFilters(t *testing.T) {
	for _, status := range []string{"400", "401", "429", "499", "500", "507", "598"} {
		ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
		ctx.Request = httptest.NewRequest(http.MethodGet, "/?request_id=forwarded&status="+status, nil)
		filter, ok := parseOpsErrorLogFilter(ctx, true)
		require.True(t, ok)
		require.Equal(t, "forwarded", filter.RequestID)
		require.NotZero(t, filter.StatusCode)
		service, err := parseServiceErrorFilter(ctx, time.Now())
		require.NoError(t, err)
		require.Equal(t, status, service.Status)
		require.Equal(t, "forwarded", service.RequestID)
	}
}
