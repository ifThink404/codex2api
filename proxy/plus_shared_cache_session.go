package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"sync"

	"github.com/codex2api/auth"
	"github.com/google/uuid"
)

const (
	siwcPlusSharedWireDomain           = "siwc-wire-session-plus-shared-v1"
	siwcPlusSharedPromptDomain         = "siwc-prompt-cache-plus-shared-v1"
	siwcPlusSharedUnknownSessionDomain = "siwc-unknown-session-plus-shared-v1"
	plusSharedUnknownSessionRounds     = 200000
)

type siwcPlusSharedCacheSessionKey struct{}

var siwcPlusSharedCacheHMACKey = sync.OnceValue(func() []byte {
	secret := strings.TrimSpace(os.Getenv("CODEX_CRED_ENCRYPTION_KEY"))
	sum := sha256.Sum256([]byte("codex2api:siwc-plus-shared-prompt-cache-key-v1\x00" + secret))
	return sum[:]
})

func withSIWCPlusSharedCacheSession(ctx context.Context) context.Context {
	if ctx == nil {
		return nil
	}
	return context.WithValue(ctx, siwcPlusSharedCacheSessionKey{}, true)
}

func isSIWCPlusSharedCacheSession(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(siwcPlusSharedCacheSessionKey{}).(bool)
	return v
}

func isPlusSharedCacheSessionActive(ctx context.Context) bool {
	if isSIWCPlusSharedCacheSession(ctx) {
		return true
	}
	route := siwcHTTPRouteFrom(ctx)
	return route != nil && route.PlusShared
}

// isPlusSharedCacheSessionAccount uses the same Plus/UF group-name recognition as
// Plus Fast tier routing, but strictly requires the selected account itself to
// belong to Plus so non-Plus accounts keep per-account cache isolation.
// Both the runtime switch and group membership are read from in-memory snapshots.
func isPlusSharedCacheSessionAccount(ctx context.Context, store *auth.Store, account *auth.Account) bool {
	if !plusSharedCacheSessionEnabled.Load() || account == nil || !account.IsSIWC() {
		return false
	}
	if id := PayloadRuleIdentityFromContext(ctx); id != nil && id.AccountResolved {
		return hasPlusServiceTierGroup(id.AccountGroupNames) && !hasUFServiceTierGroup(id.AccountGroupNames)
	}
	if store != nil {
		return store.MatchAccountGroupNames(account, isPlusServiceTierGroup) &&
			!store.MatchAccountGroupNames(account, isUFServiceTierGroup)
	}
	return false
}

// siwcPlusSharedWireIDs derives account-independent UUIDv5 Session-Id / Thread-Id
// from the downstream caller owner and session/thread seeds only.
func siwcPlusSharedWireIDs(owner, session, thread string) (string, string) {
	scoped := func(domain, value string) string {
		tuple, _ := json.Marshal([4]any{siwcPlusSharedWireDomain, owner, domain, value})
		return uuid.NewSHA1(uuid.NameSpaceOID, tuple).String()
	}
	root := scoped("session", session)
	if thread == "" || thread == session {
		return root, root
	}
	return root, scoped("thread", thread)
}

// siwcPlusSharedPromptCacheKey scopes prompt_cache_key by caller owner without
// accountID or credential owner so Plus accounts converge on one upstream key.
func siwcPlusSharedPromptCacheKey(owner, key string) string {
	scope, _ := json.Marshal([3]string{siwcPlusSharedPromptDomain, owner, key})
	mac := hmac.New(sha256.New, siwcPlusSharedCacheHMACKey())
	_, _ = mac.Write(scope)
	return hex.EncodeToString(mac.Sum(nil))
}
