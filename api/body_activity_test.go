package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/internal/perfmon"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestBodyActivityUsesOriginalRequestCancellation(t *testing.T) {
	for _, cancelClient := range []bool{false, true} {
		t.Run(map[bool]string{false: "handler_cleanup", true: "client_disconnected"}[cancelClient], func(t *testing.T) {
			clientContext, cancel := context.WithCancel(t.Context())
			defer cancel()
			router := gin.New()
			router.Use(BodyCacheMiddleware())
			router.POST("/v1/responses", func(c *gin.Context) {
				derived, finish := context.WithCancel(c.Request.Context())
				defer finish()
				c.Request = c.Request.WithContext(derived)
				if cancelClient {
					cancel()
				}
				c.Status(http.StatusOK)
			})
			before := perfmon.ActivitySnapshot()
			request := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"input":"hello"}`)).WithContext(clientContext)
			router.ServeHTTP(httptest.NewRecorder(), request)
			after := perfmon.ActivitySnapshot()
			require.EqualValues(t, 1, after.Started-before.Started)
			require.EqualValues(t, 1, after.Completed-before.Completed)
			if cancelClient {
				require.EqualValues(t, 1, after.Canceled-before.Canceled)
			} else {
				require.Zero(t, after.Canceled-before.Canceled, "internal cleanup is not a client disconnect")
			}
		})
	}
}
