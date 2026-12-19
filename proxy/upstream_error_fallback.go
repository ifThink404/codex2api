package proxy

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// Used only after structured error fields provided no message. Plain-text
// failures still have a cause; missing details must not imply a known cause.
// Never return an HTML page, malformed JSON fragment, or opaque binary body.
func publicUpstreamFallbackCause(c *gin.Context, body []byte, status int, code string) string {
	prefix := "上游未能完成请求"
	if status >= 400 && status <= 599 {
		prefix = fmt.Sprintf("上游返回 HTTP %d", status)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		// The transport privacy reader can discard non-JSON error bodies before
		// retry classification. Recover its bounded diagnostic only for the
		// public error copy; keep the original retry/account inputs unchanged.
		if capture := capturedHTTPError(c, status); capture != nil {
			if capture.readError != "" {
				return prefix + "，读取错误响应失败：" + publicUpstreamCause(c, capture.readError)
			}
			if capture.filtered {
				trimmed = bytes.TrimSpace(capture.prefix)
			}
		}
	}
	if len(trimmed) == 0 {
		return prefix + "，响应体为空，未提供错误详情。"
	}
	if !gjson.ValidBytes(trimmed) {
		switch trimmed[0] {
		case '<':
			return prefix + "，返回了 HTML/XML 错误页面，未提供结构化错误详情。"
		case '{', '[':
			return prefix + "，错误响应不是有效的 JSON，无法提取错误详情。"
		}
		if utf8.Valid(trimmed) && !bytes.ContainsRune(trimmed, '\x00') {
			if isGenericUpstreamFailureMessage(string(trimmed)) {
				return prefix + "，上游未提供具体错误说明。"
			}
			// Redact before truncating so cutting a token cannot expose its prefix.
			return security.SafeTruncate(strings.Join(strings.Fields(publicUpstreamCause(c, string(trimmed))), " "), 1000)
		}
		return prefix + "，响应中没有可读的错误详情。"
	}
	code = strings.TrimSpace(code)
	switch code {
	case "", "upstream_error", "server_error", "internal_error", "service_unavailable":
		return prefix + "，响应中未提供具体错误说明。"
	default:
		return fmt.Sprintf("%s，错误码：%s；上游未提供具体错误说明。", prefix, security.SafeTruncate(publicUpstreamCause(c, code), 256))
	}
}

// Recognize only legacy blanket messages at the error boundary. Never scan or
// rewrite model output, or turn an actionable upstream cause into a fallback.
func isGenericUpstreamFailureMessage(message string) bool {
	message = strings.TrimSpace(message)
	switch strings.ToLower(message) {
	case "上游请求失败，请稍后重试。", "upstream request failed", "upstream service error":
		return true
	}
	return strings.HasPrefix(message, "Upstream request failed (status ") && strings.HasSuffix(message, ")")
}
