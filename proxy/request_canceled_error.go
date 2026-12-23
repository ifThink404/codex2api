package proxy

import (
	"context"
	"errors"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
)

// A canceled queued request has no upstream failure to retry or charge to the
// account. Do not replace a gateway retry deadline or a real upstream error.
func writeCanceledRequestError(c *gin.Context, err error) bool {
	if c == nil || c.Request == nil || c.Request.Context().Err() == nil ||
		!errors.Is(err, context.Canceled) || continuousRetryDeadlineExceeded(c.Request.Context()) {
		return false
	}
	apiError := api.NewAPIError("request_canceled", "下游请求已取消", api.ErrorTypeInvalidRequest)
	UpstreamTransportObserver(c.Request.Context()).Failure("downstream", "request_canceled", 0)
	api.ObserveError(c, logStatusClientClosed, apiError)
	if !c.Writer.Written() {
		c.JSON(logStatusClientClosed, gin.H{"error": apiError})
	}
	return true
}
