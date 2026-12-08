package proxy

import (
	"strings"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
)

// Correlation only: an unsigned request ID never authenticates a NewAPI user
// and must not replace the gateway's unique per-request/turn identifier.
func forwardedRequestID(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return ""
	}
	if value, ok := c.Get(newAPIPolicyMetaContextKey); ok {
		if policy, valid := value.(verifiedNewAPIPolicyContext); valid && policy.MetaVerified {
			if id := diagnosticRequestID(policy.Identity.RequestID); id != "" {
				return id
			}
		}
	}
	for _, name := range []string{"X-NewAPI-Request-ID", "X-Request-ID", "Request-ID", "X-Oneapi-Request-Id"} {
		if value := strings.TrimSpace(c.GetHeader(name)); value != "" {
			return diagnosticRequestID(value)
		}
	}
	return ""
}

// RequestLogIDs returns bounded correlation values, never authentication.
// The request trace is shared with usage diagnostics; pre-handler failures
// fall back to the ingress ID. Unrecognized values are hashed by the existing
// diagnostic projection rather than copied into the process log.
func RequestLogIDs(c *gin.Context) (string, string) {
	if c == nil || c.Request == nil {
		return "", ""
	}
	// Logging only needs the ID, not a copy of the transport diagnostic structure.
	var id string
	if trace := upstreamTraceFromContext(c.Request.Context()); trace != nil {
		trace.mu.Lock()
		id = trace.requestID
		trace.mu.Unlock()
	}
	if id == "" {
		if request := api.GetRequestContext(c); request != nil {
			id = request.RequestID
		}
	}
	return diagnosticRequestID(id), forwardedRequestID(c)
}
