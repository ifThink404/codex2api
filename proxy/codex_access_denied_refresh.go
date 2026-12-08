package proxy

import (
	"net/http"
	"strings"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

// Called at error boundaries only; never inspect successful model/tool output.
// Match the structured cause, not an access_denied mention inside a message.
func requestCodexAccessDeniedRefresh(store *auth.Store, account *auth.Account, status int, body []byte) bool {
	if store == nil || account == nil || !isCodexAccessDenied(status, body) {
		return false
	}
	return store.RequestCodexAccessDeniedRefresh(account)
}

func isCodexAccessDenied(status int, body []byte) bool {
	if status != http.StatusForbidden || len(body) == 0 || len(body) > 1<<20 || !gjson.ValidBytes(body) {
		return false
	}
	for _, path := range []string{"detail.error_code", "error.detail.error_code", "response.error.detail.error_code", "response.status_details.error.detail.error_code"} {
		value := gjson.GetBytes(body, path)
		if value.Type == gjson.String && strings.EqualFold(strings.TrimSpace(value.String()), "access_denied") {
			return true
		}
	}
	return false
}
