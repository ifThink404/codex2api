package proxy

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/tidwall/gjson"
)

// Called only on a failed, pre-payload handshake. coder/websocket already
// retains a bounded error body; restore every byte for final diagnostics.
// An admission/auth/quota 503 must not become a transport retry.
func siwcHandshakeRetryDelay(response *http.Response) (time.Duration, bool) {
	if response == nil || response.Body == nil {
		return 0, false
	}
	switch response.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
	default:
		return 0, false
	}
	delay := parseRetryAfterHeader(response.Header.Get("Retry-After"))
	if delay > time.Second {
		return 0, false
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), response.Body), response.Body}
	if err != nil || len(body) > 4096 || isHardStopUpstreamPolicy(body) {
		return 0, false
	}
	if gjson.ValidBytes(body) {
		failure := encryptedErrorObject(body)
		switch strings.ToLower(strings.TrimSpace(failure.Get("code").String())) {
		case "", "server_error", "upstream_error", "server_is_overloaded", "temporarily_unavailable":
		default:
			return 0, false
		}
		switch strings.ToLower(strings.TrimSpace(failure.Get("type").String())) {
		case "", "server_error", "upstream_error":
		default:
			return 0, false
		}
	} else if raw := bytes.TrimSpace(body); len(raw) > 0 && (raw[0] == '{' || raw[0] == '[') {
		return 0, false // A truncated structured rejection cannot be classified.
	}
	return max(delay, 250*time.Millisecond), true
}
