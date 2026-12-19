package proxy

import (
	"regexp"
	"strings"

	"github.com/codex2api/internal/upstreamprivacy"
	"github.com/gin-gonic/gin"
)

var publicErrorPrivateReference = regexp.MustCompile(`(?i)\b(account|session|response|openai[-_]organization|x-request-id)\s*[:=]\s*[^\s,;"'{}]+`)
var publicErrorSOCKSTarget = regexp.MustCompile(`(?i)(socks connect (?:tcp[46]?|udp[46]?) [^\s]+->)(?:\[[^\]\s]+\]|[^\s:]+):([0-9]+)`)

// Keep the upstream cause while retaining existing credential/route redaction.
// A local handshake diagnostic is not the upstream error: discard its appended
// headers and expose only the original error message inside the captured body.
func publicUpstreamCause(c *gin.Context, value string) string {
	if strings.HasPrefix(value, "websocket handshake failed:") {
		if i := strings.Index(value, "\n{"); i >= 0 {
			if message, _, _ := upstreamErrorFields([]byte(value[i+1:])); message != "" {
				value = message
			}
		}
	}
	value = redactUpstreamErrorSecrets(c, value)
	value = diagnosticURL.ReplaceAllString(value, "[upstream URL]")
	// SOCKS embeds the target without a URL scheme. Restrict redaction to the
	// network error's address pair so dotted parameter names remain actionable.
	value = publicErrorSOCKSTarget.ReplaceAllString(value, "${1}[host]:${2}")
	value = diagnosticIP.ReplaceAllString(value, "[IP]")
	value = diagnosticToken.ReplaceAllString(value, "[REDACTED]")
	value = publicErrorPrivateReference.ReplaceAllString(value, "${1}=[REDACTED]")
	return upstreamprivacy.ErrorText(upstreamprivacy.Text(value))
}
