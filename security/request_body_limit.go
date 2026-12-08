package security

import (
	"sync/atomic"

	"github.com/gin-gonic/gin"
)

var requestBodyFallback atomic.Int64
var requestBodyConfiguredMiB atomic.Int64

// SetRequestBodyFallback seeds the legacy environment default at startup.
func SetRequestBodyFallback(bytes int) { requestBodyFallback.Store(int64(bytes)) }

// SetRequestBodyLimitMiB publishes only a successfully persisted setting.
// Zero preserves the legacy environment/default value on upgraded installations.
func SetRequestBodyLimitMiB(mib int) { requestBodyConfiguredMiB.Store(int64(mib)) }

func ResolveRequestBodyLimitMiB(mib int) int {
	if mib > 0 {
		return mib
	}
	return requestBodyFallbackBytes() / (1 << 20)
}

func requestBodyFallbackBytes() int {
	if n := requestBodyFallback.Load(); n > 0 {
		return int(n)
	}
	return DefaultMaxRequestBodySize
}

func MaxRequestBodySize() int {
	if mib := requestBodyConfiguredMiB.Load(); mib > 0 {
		return int(mib) * (1 << 20)
	}
	return requestBodyFallbackBytes()
}

const requestBodyLimitKey = "codex2api_request_body_limit"

// RequestBodyLimit keeps raw, decoded and handler checks consistent for a request.
func RequestBodyLimit(c *gin.Context) int {
	if n, ok := c.Get(requestBodyLimitKey); ok {
		return n.(int)
	}
	return MaxRequestBodySize()
}
