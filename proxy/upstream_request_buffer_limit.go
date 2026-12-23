package proxy

import (
	"bytes"
	"net/http"
)

const upstreamRequestBufferLimitBody = "exceeded request buffer limit while retrying upstream"
const upstreamRequestBufferLimitLogMessage = "上游请求缓冲区超限（HTTP 507，上游内部重试无法缓冲完整请求）"

// Recognize only the observed fixed proxy response. Arbitrary text/HTML stays
// redacted, and unrelated 507 responses retain their existing policy.
func isUpstreamRequestBufferLimit(status int, body []byte) bool {
	return status == http.StatusInsufficientStorage &&
		bytes.EqualFold(bytes.TrimSpace(body), []byte(upstreamRequestBufferLimitBody))
}
