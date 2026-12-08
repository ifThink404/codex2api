package admin

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestUsageDiagnosticFilterValidation(t *testing.T) {
	for _, query := range []string{"safety_buffering=normal&first_token_gt_ms=5000", "safety_buffering=abnormal&first_token_gt_ms=0", "safety_buffering=unknown&first_token_gt_ms=2147483647"} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/usage/logs?"+query, nil)
		filter, ok := parseUsageLogsFilter(c, time.Now().Add(-time.Hour), time.Now())
		require.True(t, ok)
		require.NotNil(t, filter.FirstTokenGT)
		require.NotEmpty(t, filter.SafetyBuffering)
	}
	for _, query := range []string{"safety_buffering=false", "safety_buffering=error", "first_token_gt_ms=-1", "first_token_gt_ms=1.5", "first_token_gt_ms=2147483648", "first_token_gt_ms=NaN"} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/usage/logs?"+query, nil)
		_, ok := parseUsageLogsFilter(c, time.Now().Add(-time.Hour), time.Now())
		require.False(t, ok)
		require.Equal(t, 400, w.Code)
	}
}
