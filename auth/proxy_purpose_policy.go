package auth

import (
	"github.com/codex2api/database"
	"sync/atomic"
)

type ProxyPurpose string

const (
	ProxyNativeRefresh   ProxyPurpose = "native_refresh"
	ProxySIWCRefresh     ProxyPurpose = "siwc_refresh"
	ProxyUsage           ProxyPurpose = "usage"
	ProxyPersonalCredits ProxyPurpose = "personal_credits"
	ProxySubscription    ProxyPurpose = "subscription"
	ProxyModels          ProxyPurpose = "models"
)

// Process-wide egress policy, shared with the maintenance transports. No network
// or database query is needed on the request path. Reloaded from DB at startup.
var proxyPurposePolicy atomic.Pointer[database.ProxyPurposePolicy]

func SetProxyPurposePolicy(p database.ProxyPurposePolicy) { proxyPurposePolicy.Store(&p) }
func CurrentProxyPurposePolicy() database.ProxyPurposePolicy {
	if p := proxyPurposePolicy.Load(); p != nil {
		return *p
	}
	return database.DefaultProxyPurposePolicy()
}
func PurposeProxyEnabled(purpose ProxyPurpose) bool {
	p := CurrentProxyPurposePolicy()
	switch purpose {
	case ProxyNativeRefresh:
		return p.NativeRefresh
	case ProxySIWCRefresh:
		return p.SIWCRefresh
	case ProxyUsage:
		return p.Usage
	case ProxyPersonalCredits:
		return p.PersonalCredits
	case ProxySubscription:
		return p.Subscription
	case ProxyModels:
		return p.Models
	}
	return true
}
func PurposeProxyURL(purpose ProxyPurpose, proxy string, accounts ...*Account) string {
	if !PurposeProxyEnabled(purpose) {
		if len(accounts) > 0 {
			return LocalProxyURL(accounts[0])
		}
		return ""
	}
	if len(accounts) > 0 {
		return ResolveRequestProxy(accounts[0], proxy)
	}
	return proxy
}

func (s *Store) ResolveUsablePurposeProxyForAccount(account *Account, purpose ProxyPurpose) (string, bool) {
	if s == nil || account == nil {
		return "", false
	}
	if !PurposeProxyEnabled(purpose) {
		route := account.LocalProxyRoute()
		return route.URL, route.Usable
	}
	return s.ResolveUsableProxyForAccount(account)
}
