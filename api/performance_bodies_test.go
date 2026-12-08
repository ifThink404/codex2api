package api

import (
	"bytes"
	"context"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/internal/perfmon"
	"github.com/gin-gonic/gin"
)

func TestBodyMonitoringCachesOnceAndReleasesOnPanicOrCancel(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, cached := range []bool{false, true} {
		before := perfmon.BodySnapshot()[0]
		r := gin.New()
		r.Use(RecoveryMiddleware())
		body := bytes.Repeat([]byte("private-body"), 2000)
		if cached {
			r.Use(func(c *gin.Context) { c.Set("raw_body", body) })
		}
		r.Use(BodyCacheMiddleware())
		r.POST("/v1/responses", func(c *gin.Context) {
			got := perfmon.BodySnapshot()[0]
			if got.Active-before.Active != 1 || got.Bytes-before.Bytes != int64(len(body)) || got.CapacityBytes-before.CapacityBytes < int64(len(body)) {
				t.Errorf("body not measured exactly once: %+v", got)
			}
			if !bytes.Equal(GetRawBody(c), body) {
				t.Error("monitoring changed body")
			}
			panic("test unwind")
		})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req := httptest.NewRequest("POST", "/v1/responses", bytes.NewReader(body)).WithContext(ctx)
		r.ServeHTTP(httptest.NewRecorder(), req)
		after := perfmon.BodySnapshot()[0]
		if after.Active != before.Active || after.CapacityBytes != before.CapacityBytes || after.Canceled-before.Canceled != 1 {
			t.Fatalf("leaked body lease after panic/cancel: %+v", after)
		}
	}
}
