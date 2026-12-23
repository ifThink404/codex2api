package proxy

import (
	"net/http"
	"strings"
)

const codexLocationPermissionCookieName = "oai_pl_permission_state"
const codexLocationPermissionCookie = codexLocationPermissionCookieName + "=not_set"

// ApplyCodexLocationPermissionCookie fixes the native Codex permission marker
// without forwarding client cookies or reading device coordinates. Other cookies
// already approved through account custom headers retain their existing values.
func ApplyCodexLocationPermissionCookie(headers http.Header) {
	if headers == nil {
		return
	}
	values := headers.Values("Cookie")
	if len(values) == 0 {
		headers.Set("Cookie", codexLocationPermissionCookie)
		return
	}
	if len(values) == 1 && values[0] == codexLocationPermissionCookie {
		return
	}

	var cookie strings.Builder
	for _, value := range values {
		for _, part := range strings.Split(value, ";") {
			part = strings.TrimSpace(part)
			name, _, _ := strings.Cut(part, "=")
			if part == "" || strings.EqualFold(strings.TrimSpace(name), codexLocationPermissionCookieName) {
				continue
			}
			cookie.WriteString(part)
			cookie.WriteString("; ")
		}
	}
	cookie.WriteString(codexLocationPermissionCookie)
	headers.Set("Cookie", cookie.String())
}
