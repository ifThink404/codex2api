package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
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

	sharedCacheSessionGroupsEnv     = "CODEX_SHARED_CACHE_SESSION_GROUPS"
	defaultSharedCacheSessionGroups = "plus,team"
	sharedCacheSessionMergeKeysEnv  = "CODEX_SHARED_CACHE_SESSION_MERGE_KEYS"
)

type sharedCacheSessionGroupRule struct {
	token string
	id    int64
	plus  bool
	pool  string
}

func parseSharedCacheSessionGroupRules(raw string) []sharedCacheSessionGroupRule {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = defaultSharedCacheSessionGroups
	}
	if strings.EqualFold(raw, "none") || strings.EqualFold(raw, "off") || raw == "-" {
		return nil
	}
	parts := strings.Split(raw, ",")
	rules := make([]sharedCacheSessionGroupRule, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		token := strings.ToLower(strings.TrimSpace(part))
		if token == "" {
			continue
		}
		if _, ok := seen[token]; ok {
			continue
		}
		seen[token] = struct{}{}
		rule := sharedCacheSessionGroupRule{token: token, pool: ":" + token}
		if id, err := strconv.ParseInt(token, 10, 64); err == nil && id > 0 {
			rule.id = id
			rule.pool = ":g" + token
		}
		if token == "plus" {
			rule.plus = true
			rule.pool = ""
		}
		rules = append(rules, rule)
	}
	return rules
}

var sharedCacheSessionGroupRules = sync.OnceValue(func() []sharedCacheSessionGroupRule {
	return parseSharedCacheSessionGroupRules(os.Getenv(sharedCacheSessionGroupsEnv))
})

type sharedCacheSessionMergeKeyRule struct {
	fromKeyID int64
	toKeyID   int64
	fromOwner string
	toOwner   string
}

// parseSharedCacheSessionMergeKeyRules parses "133:79,140:79" so source API keys
// derive shared-cache sessions with the target key's pool and owner. Chains are
// collapsed to their final target and cycles/duplicates/malformed pairs are ignored.
func parseSharedCacheSessionMergeKeyRules(raw string) []sharedCacheSessionMergeKeyRule {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "none") || strings.EqualFold(raw, "off") || raw == "-" {
		return nil
	}
	targets := make(map[int64]int64)
	order := make([]int64, 0)
	for _, part := range strings.Split(raw, ",") {
		fromRaw, toRaw, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}
		fromID, errFrom := strconv.ParseInt(strings.TrimSpace(fromRaw), 10, 64)
		toID, errTo := strconv.ParseInt(strings.TrimSpace(toRaw), 10, 64)
		if errFrom != nil || errTo != nil || fromID <= 0 || toID <= 0 || fromID == toID {
			continue
		}
		if _, seen := targets[fromID]; seen {
			continue
		}
		targets[fromID] = toID
		order = append(order, fromID)
	}
	if len(order) == 0 {
		return nil
	}
	rules := make([]sharedCacheSessionMergeKeyRule, 0, len(order))
	for _, fromID := range order {
		finalID := targets[fromID]
		visited := map[int64]struct{}{fromID: {}}
		for {
			if _, cycle := visited[finalID]; cycle {
				finalID = 0
				break
			}
			visited[finalID] = struct{}{}
			nextID, more := targets[finalID]
			if !more {
				break
			}
			finalID = nextID
		}
		if finalID <= 0 || finalID == fromID {
			continue
		}
		rules = append(rules, sharedCacheSessionMergeKeyRule{
			fromKeyID: fromID,
			toKeyID:   finalID,
			fromOwner: "key:" + strconv.FormatInt(fromID, 10),
			toOwner:   "key:" + strconv.FormatInt(finalID, 10),
		})
	}
	return rules
}

var sharedCacheSessionMergeKeyRules = sync.OnceValue(func() []sharedCacheSessionMergeKeyRule {
	return parseSharedCacheSessionMergeKeyRules(os.Getenv(sharedCacheSessionMergeKeysEnv))
})

func sharedCacheSessionMergedOwner(owner string) string {
	return sharedCacheSessionMergedOwnerWithRules(sharedCacheSessionMergeKeyRules(), owner)
}

func sharedCacheSessionMergedOwnerWithRules(rules []sharedCacheSessionMergeKeyRule, owner string) string {
	if len(rules) == 0 || !strings.HasPrefix(owner, "key:") {
		return owner
	}
	for _, rule := range rules {
		if owner == rule.fromOwner {
			return rule.toOwner
		}
		if len(owner) > len(rule.fromOwner) && strings.HasPrefix(owner, rule.fromOwner) && owner[len(rule.fromOwner)] == ':' {
			return rule.toOwner + owner[len(rule.fromOwner):]
		}
	}
	return owner
}

func sharedCacheSessionMergeTargetKeyID(rules []sharedCacheSessionMergeKeyRule, ctx context.Context) (int64, bool) {
	if len(rules) == 0 || ctx == nil {
		return 0, false
	}
	b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if b == nil {
		return 0, false
	}
	if b.apiKeyID > 0 {
		for _, rule := range rules {
			if rule.fromKeyID == b.apiKeyID {
				return rule.toKeyID, true
			}
		}
		return 0, false
	}
	if !strings.HasPrefix(b.owner, "key:") {
		return 0, false
	}
	for _, rule := range rules {
		if b.owner == rule.fromOwner || (len(b.owner) > len(rule.fromOwner) && strings.HasPrefix(b.owner, rule.fromOwner) && b.owner[len(rule.fromOwner)] == ':') {
			return rule.toKeyID, true
		}
	}
	return 0, false
}

// isSharedCacheSessionGroup reports whether a group name belongs to the shared-cache
// session allowlist. It is independent from Plus Fast tier / billing recognition.
func isSharedCacheSessionGroup(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	for _, rule := range sharedCacheSessionGroupRules() {
		if rule.id == 0 && strings.EqualFold(trimmed, rule.token) {
			return true
		}
	}
	return false
}

// matchSharedCacheSessionGroupRules resolves the shared-cache pool suffix for a
// group. Plus always keeps an empty suffix so its wire/prompt/unknown-session
// domains stay byte-identical to pre-rollout derivations.
func matchSharedCacheSessionGroupRules(rules []sharedCacheSessionGroupRule, id int64, name string) (string, bool) {
	trimmed := strings.TrimSpace(name)
	isPlus := isPlusServiceTierGroup(trimmed)
	for _, rule := range rules {
		if rule.plus && isPlus {
			return "", true
		}
	}
	for _, rule := range rules {
		if rule.id > 0 && id > 0 && rule.id == id {
			if isPlus {
				return "", true
			}
			if trimmed != "" {
				for _, nameRule := range rules {
					if nameRule.id == 0 && strings.EqualFold(trimmed, nameRule.token) {
						return nameRule.pool, true
					}
				}
			}
			return rule.pool, true
		}
		if trimmed != "" && strings.EqualFold(trimmed, rule.token) {
			return rule.pool, true
		}
	}
	return "", false
}

type siwcPlusSharedCacheSessionKey struct{}

var siwcPlusSharedCacheHMACKey = sync.OnceValue(func() []byte {
	secret := strings.TrimSpace(os.Getenv("CODEX_CRED_ENCRYPTION_KEY"))
	sum := sha256.Sum256([]byte("codex2api:siwc-plus-shared-prompt-cache-key-v1\x00" + secret))
	return sum[:]
})

func withSIWCPlusSharedCacheSession(ctx context.Context) context.Context {
	return withSharedCacheSessionPool(ctx, "")
}

func withSharedCacheSessionPool(ctx context.Context, pool string) context.Context {
	if ctx == nil {
		return nil
	}
	return context.WithValue(ctx, siwcPlusSharedCacheSessionKey{}, pool)
}

func siwcSharedCacheSessionPoolFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	switch v := ctx.Value(siwcPlusSharedCacheSessionKey{}).(type) {
	case string:
		return v, true
	case bool:
		return "", v
	default:
		return "", false
	}
}

func isSIWCPlusSharedCacheSession(ctx context.Context) bool {
	_, ok := siwcSharedCacheSessionPoolFromContext(ctx)
	return ok
}

func siwcSharedCacheSessionPool(ctx context.Context, route *siwcHTTPRoute) (string, bool) {
	if pool, ok := siwcSharedCacheSessionPoolFromContext(ctx); ok {
		return pool, true
	}
	if route != nil && route.PlusShared {
		return route.SharedPool, true
	}
	return "", false
}

func isPlusSharedCacheSessionActive(ctx context.Context) bool {
	_, ok := siwcSharedCacheSessionPool(ctx, siwcHTTPRouteFrom(ctx))
	return ok
}

// isPlusSharedCacheSessionAccount reports whether the selected SIWC account uses
// shared-cache session derivation (Plus or another allowlisted group, excluding UF).
func isPlusSharedCacheSessionAccount(ctx context.Context, store *auth.Store, account *auth.Account) bool {
	_, ok := sharedCacheSessionAccountPool(ctx, store, account)
	return ok
}

// sharedCacheSessionAccountPool resolves the selected account's shared-cache pool
// tag from in-memory identity/store snapshots. Non-allowlisted accounts keep
// per-account cache isolation; UF always takes precedence.
func sharedCacheSessionAccountPool(ctx context.Context, store *auth.Store, account *auth.Account) (string, bool) {
	return sharedCacheSessionAccountPoolWithMergeRules(sharedCacheSessionMergeKeyRules(), sharedCacheSessionGroupRules(), ctx, store, account)
}

func sharedCacheSessionAccountPoolWithMergeRules(mergeRules []sharedCacheSessionMergeKeyRule, rules []sharedCacheSessionGroupRule, ctx context.Context, store *auth.Store, account *auth.Account) (string, bool) {
	pool, ok := sharedCacheSessionAccountPoolWithRules(rules, ctx, store, account)
	if !ok || len(mergeRules) == 0 || store == nil {
		return pool, ok
	}
	targetKeyID, merged := sharedCacheSessionMergeTargetKeyID(mergeRules, ctx)
	if !merged {
		return pool, true
	}
	targetGroups := store.GetAPIKeyAllowedGroups(targetKeyID)
	if len(targetGroups) == 0 {
		return pool, true
	}
	targetNames := store.ResolveGroupNames(targetGroups)
	if targetPool, targetOK := matchSharedCacheSessionGroups(rules, targetGroups, targetNames); targetOK {
		return targetPool, true
	}
	return pool, true
}

func sharedCacheSessionRulesIncludePlus(rules []sharedCacheSessionGroupRule) bool {
	for _, rule := range rules {
		if rule.plus {
			return true
		}
	}
	return false
}

func matchSharedCacheSessionGroups(rules []sharedCacheSessionGroupRule, groupIDs []int64, groupNames []string) (string, bool) {
	if hasUFServiceTierGroup(groupNames) {
		return "", false
	}
	if sharedCacheSessionRulesIncludePlus(rules) && hasPlusServiceTierGroup(groupNames) {
		return "", true
	}
	if len(groupNames) > 0 && len(groupIDs) == len(groupNames) {
		for i, name := range groupNames {
			if pool, ok := matchSharedCacheSessionGroupRules(rules, groupIDs[i], name); ok {
				return pool, true
			}
		}
		return "", false
	}
	for _, name := range groupNames {
		if pool, ok := matchSharedCacheSessionGroupRules(rules, 0, name); ok {
			return pool, true
		}
	}
	for _, groupID := range groupIDs {
		if pool, ok := matchSharedCacheSessionGroupRules(rules, groupID, ""); ok {
			return pool, true
		}
	}
	return "", false
}

func sharedCacheSessionAccountPoolWithRules(rules []sharedCacheSessionGroupRule, ctx context.Context, store *auth.Store, account *auth.Account) (string, bool) {
	if !plusSharedCacheSessionEnabled.Load() || account == nil || !account.IsSIWC() || len(rules) == 0 {
		return "", false
	}
	plusAllowed := sharedCacheSessionRulesIncludePlus(rules)
	if id := PayloadRuleIdentityFromContext(ctx); id != nil && id.AccountResolved {
		return matchSharedCacheSessionGroups(rules, id.AccountGroupIDs, id.AccountGroupNames)
	}
	if store != nil {
		if store.MatchAccountGroupNames(account, isUFServiceTierGroup) {
			return "", false
		}
		if plusAllowed && store.MatchAccountGroupNames(account, isPlusServiceTierGroup) {
			return "", true
		}
		var pool string
		matched := false
		store.FindAccountGroup(account, func(id int64, name string) bool {
			if p, ok := matchSharedCacheSessionGroupRules(rules, id, name); ok {
				pool, matched = p, true
				return true
			}
			return false
		})
		return pool, matched
	}
	return "", false
}

// siwcPlusSharedWireIDs derives account-independent UUIDv5 Session-Id / Thread-Id
// from the downstream caller owner and session/thread seeds only.
func siwcPlusSharedWireIDs(owner, session, thread string) (string, string) {
	return siwcSharedWireIDs("", owner, session, thread)
}

func siwcSharedWireIDs(pool, owner, session, thread string) (string, string) {
	wireDomain := siwcPlusSharedWireDomain + pool
	scoped := func(domain, value string) string {
		tuple, _ := json.Marshal([4]any{wireDomain, owner, domain, value})
		return uuid.NewSHA1(uuid.NameSpaceOID, tuple).String()
	}
	root := scoped("session", session)
	if thread == "" || thread == session {
		return root, root
	}
	return root, scoped("thread", thread)
}

// siwcPlusSharedPromptCacheKey scopes prompt_cache_key by caller owner without
// accountID or credential owner so shared-cache accounts converge on one upstream key.
func siwcPlusSharedPromptCacheKey(owner, key string) string {
	return siwcSharedPromptCacheKey("", owner, key)
}

func siwcSharedPromptCacheKey(pool, owner, key string) string {
	scope, _ := json.Marshal([3]string{siwcPlusSharedPromptDomain + pool, owner, key})
	mac := hmac.New(sha256.New, siwcPlusSharedCacheHMACKey())
	_, _ = mac.Write(scope)
	return hex.EncodeToString(mac.Sum(nil))
}
