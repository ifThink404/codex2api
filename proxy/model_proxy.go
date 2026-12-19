package proxy

import (
	"github.com/codex2api/auth"
	"sync/atomic"
)

// Keep this hot-path policy separate from maintenance transports. The zero
// value preserves proxy use for old installations and embedded callers.
var modelProxyDisabled atomic.Bool

// ModelRequestProxyURL must run after account-proxy fallback, before selecting
// an HTTP client or a WS pool key, so an empty override cannot revive the pin.
func ModelRequestProxyURL(proxyURL string, accounts ...*auth.Account) string {
	if modelProxyDisabled.Load() {
		if len(accounts) > 0 {
			url := auth.LocalProxyURL(accounts[0])
			auth.ObserveAccountProxyUse(accounts[0], url)
			return url
		}
		return ""
	}
	if len(accounts) > 0 {
		url := auth.ResolveRequestProxy(accounts[0], proxyURL)
		auth.ObserveAccountProxyUse(accounts[0], url)
		return url
	}
	return proxyURL
}

func IsModelResinEnabled() bool {
	return !modelProxyDisabled.Load() && IsResinEnabled()
}
