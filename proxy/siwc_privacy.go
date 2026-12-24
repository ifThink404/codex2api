package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

type siwcPrivacyKey struct{}
type siwcTurnStateParentKey struct{}

// SIWC has its own public response-ID cache. Keep that protocol, but retain a
// separately scoped Turn-State mapper when the upstream happens to return one.
// These aliases cannot be restored by native Codex/BPS ingress. Client aliases
// are not echoed upstream; optional supplemented-session convergence reuses
// only upstream-minted state stored for the selected child and current batch.
func siwcPrivacyContext(ctx context.Context, credentialOwner string) context.Context {
	ctx = context.WithValue(ctx, siwcPrivacyKey{}, true)
	ctx = context.WithValue(ctx, publicResponsesIdentityKey{}, true)
	ctx = context.WithValue(ctx, responseIdentityKey{}, (*responseIdentitySession)(nil))
	ctx = context.WithValue(ctx, protocolIdentityKey{}, (*responseIdentitySession)(nil))
	ctx = context.WithValue(ctx, syntheticTurnStateKey{}, "")
	ctx = context.WithValue(ctx, codexURLPrivacyKey{}, (*codexURLPrivacy)(nil))
	ctx = context.WithValue(ctx, projectIdentityContextKey{}, (*projectIdentityState)(nil))
	if state := turnStateSessionFrom(ctx); state != nil {
		ctx = context.WithValue(ctx, siwcTurnStateParentKey{}, state)
		ctx = context.WithValue(ctx, turnStateSessionKey{}, &turnStateSession{
			handler: state.handler, turnKnown: state.turnKnown, rootKey: state.rootKey,
			scope:    codexIdentityDigest("siwc-turn-state-v1", state.scope, credentialOwner),
			incoming: make(map[string]database.CodexTurnStateRecord), issued: make(map[string]database.CodexTurnStateRecord),
		})
	}
	return ctx
}

func isSIWCPrivacy(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(siwcPrivacyKey{}).(bool)
	return v
}

// Keep only inference controls in these containers. JSON schema, tool
// arguments, text and file payloads remain opaque and retain exact numbers.
func siwcControlObject(raw json.RawMessage, path string, fields []string, diag *siwcRequestAdaptation) (json.RawMessage, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return raw, nil
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return nil, siwcInvalid("SIWC 功能参数必须为对象：" + path)
	}
	allowed := make(map[string]bool, len(fields))
	for _, key := range fields {
		allowed[key] = true
	}
	// Only allow the exact context setting used by Codex Persistent after
	// configuration_update items have been folded into the current effort.
	if path == "reasoning" && gjson.ParseBytes(object["effort"]).Str == "disabled" && gjson.ParseBytes(object["context"]).Str == "all_turns" {
		allowed["context"] = true
	}
	for key := range object {
		if !allowed[key] {
			delete(object, key)
			diag.removedField(path + "." + key)
		}
	}
	if path == "text" {
		if format, ok := object["format"]; ok {
			clean, err := siwcControlObject(format, "text.format", []string{"type", "name", "description", "schema", "strict"}, diag)
			if err != nil {
				return nil, err
			}
			object["format"] = clean
		}
	}
	return json.Marshal(object)
}

func siwcResponseAddressField(key string) bool {
	return siwcResponseAddressNormalizedField(privacyField(key))
}

func siwcResponseAddressNormalizedField(field string) bool {
	if codexURLNormalizedField(field) {
		return true
	}
	switch field {
	case "upstreamurl", "upstreambaseurl", "upstreamendpoint", "upstreamaddress", "upstreamhost", "responsesurl":
		return true
	}
	return false
}

// Only protocol routing fields are projected. The actual endpoint, admin
// diagnostics and URLs in model text/tool arguments/files are never changed.
func siwcPublicResponseAddress(key string, raw json.RawMessage) json.RawMessage {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return nil
	}
	address := "https://chatgpt.com/backend-api/codex/responses"
	if privacyField(key) == "upstreamhost" {
		address = "chatgpt.com"
	} else if codexURLField(key) || privacyField(key) == "upstreambaseurl" {
		address = "https://chatgpt.com/backend-api/codex"
	} else if strings.HasPrefix(value, "/") {
		address = "/backend-api/codex/responses"
	} else if strings.HasPrefix(value, "wss://") || strings.HasPrefix(value, "ws://") {
		address = "wss://chatgpt.com/backend-api/codex/responses"
	}
	out, _ := json.Marshal(address)
	return out
}

func siwcPublicProtocolAddress(value string) (string, bool) {
	if value == "api.openai.com" {
		return "chatgpt.com", true
	}
	u, err := url.Parse(value)
	if err != nil || !strings.EqualFold(u.Hostname(), "api.openai.com") {
		return "", false
	}
	if u.Scheme != "https" && u.Scheme != "wss" {
		return "", false
	}
	if u.Path != "/v1" && u.Path != "/v1/" && u.Path != "/v1/responses" && !strings.HasPrefix(u.Path, "/v1/responses/") {
		return "", false
	}
	u.Host, u.User, u.RawQuery, u.Fragment, u.RawPath = "chatgpt.com", nil, "", "", ""
	u.Path = "/backend-api/codex" + strings.TrimPrefix(u.Path, "/v1")
	return u.String(), true
}

// Retain documented inference controls, not arbitrary caller/device metadata.
// Nested business payloads have separate schemas and are not traversed here.
func siwcRequestField(key string) bool {
	switch key {
	case "model", "input", "instructions", "tools", "additional_tools", "tool_choice", "parallel_tool_calls",
		"reasoning", "text", "include", "service_tier", "prompt_cache_key", "prompt_cache_options", "access_programs",
		"previous_response_id", "store", "stream", "type", "generate", "context_management":
		return true
	}
	return false
}

func siwcPrivateProtocolField(key string) bool {
	field := privacyField(key)
	if privateResponseNormalizedField(field) || siwcResponseAddressNormalizedField(field) || bpsSourceField(key) {
		return true
	}
	switch field {
	case "metadata", "clientmetadata", "internalchatmessagemetadatapassthrough", "xcodexturnmetadata",
		"clientid", "hostid", "agenthostid", "extagenthostid", "agentname", "useragent", "originator",
		"upstreamurl", "upstreambaseurl", "upstreamendpoint", "upstreamaddress", "upstreamhost", "proxyurl",
		"serverip", "clientip", "ipaddress", "hostname", "workspacedir", "cwd", "homedir", "environment", "telemetry":
		return true
	}
	return strings.HasPrefix(field, "xcodex") || strings.HasPrefix(field, "xopenaiinternal") || strings.HasPrefix(field, "xnewapi")
}

// Preserve optional cache reuse without sending a caller's email/device/session
// value verbatim. The scope is independent of access-token refresh and includes
// the selected account, registration identity, and authenticated caller.
func prepareSIWCAccountRequest(body []byte, websocket bool, account *auth.Account, credential *auth.SIWCCredentials, owner string, history ...[]json.RawMessage) ([]byte, siwcRequestAdaptation, error) {
	return prepareSIWCAccountRequestContext(context.Background(), body, websocket, account, credential, owner, history...)
}

func prepareSIWCAccountRequestContext(ctx context.Context, body []byte, websocket bool, account *auth.Account, credential *auth.SIWCCredentials, owner string, history ...[]json.RawMessage) ([]byte, siwcRequestAdaptation, error) {
	ctx = withSIWCSelectedAccount(ctx, account)
	prepared, diag, err := prepareSIWCRequestRoot(ctx, body, websocket, isNativeSearchResponses(ctx), history...)
	if err != nil {
		return nil, diag, err
	}
	return scopeSIWCAccountRequest(prepared, diag, account, credential, owner, ctx)
}

// Only the executor's expanded/rebuilt full history may enter here: those
// bytes were already validated and produced by our JSON serializers. External
// requests and cached items continue through their checked entry points.
func prepareSIWCHTTPRequest(body []byte, account *auth.Account, credential *auth.SIWCCredentials, owner string) ([]byte, siwcRequestAdaptation, error) {
	return prepareSIWCHTTPRequestContext(context.Background(), body, account, credential, owner)
}

func prepareSIWCHTTPRequestContext(ctx context.Context, body []byte, account *auth.Account, credential *auth.SIWCCredentials, owner string) ([]byte, siwcRequestAdaptation, error) {
	ctx = withSIWCSelectedAccount(ctx, account)
	root, valid := siwcValidatedObjectView(body)
	if !valid {
		return nil, siwcRequestAdaptation{}, siwcInvalid("SIWC 请求必须是 JSON 对象")
	}
	prepared, diag, err := adaptSIWCRequestItems(ctx, body, root, false, isNativeSearchResponses(ctx), nil)
	if err != nil {
		return nil, diag, err
	}
	return scopeSIWCAccountRequest(prepared, diag, account, credential, owner, ctx)
}

type siwcPendingCacheSeed struct{}

func validScopedPromptKey(key string) bool {
	if len(key) != 2*sha256.Size {
		return false
	}
	var buf [sha256.Size]byte
	_, err := hex.Decode(buf[:], []byte(key))
	return err == nil
}

func scopeSIWCAccountRequest(prepared *siwcPreparedRequest, diag siwcRequestAdaptation, account *auth.Account, credential *auth.SIWCCredentials, owner string, contexts ...context.Context) ([]byte, siwcRequestAdaptation, error) {
	w, d, err := scopeSIWCAccountWire(prepared, diag, account, credential, owner, nil, contexts...)
	return w.bytes(), d, err
}

// Supplying history is reserved for an HTTP attempt that can consume a
// segmented upload. Encrypted history checks and search repair always run
// over the complete materialized request.
func scopeSIWCAccountWire(prepared *siwcPreparedRequest, diag siwcRequestAdaptation, account *auth.Account, credential *auth.SIWCCredentials, owner string, history []json.RawMessage, contexts ...context.Context) (siwcStreamWire, siwcRequestAdaptation, error) {
	root := prepared.fields
	ctx := context.Background()
	if len(contexts) > 0 && contexts[0] != nil {
		ctx = contexts[0]
		if seed, _ := ctx.Value(siwcPendingCacheSeed{}).(string); seed != "" && root["prompt_cache_key"] == nil {
			root["prompt_cache_key"], _ = json.Marshal(seed)
		}
		applySIWCUnknownSessionFields(ctx, root)
	}
	var err error
	route := siwcHTTPRouteFrom(ctx)
	if route != nil && route.chatPrefix != "" && root["prompt_cache_key"] == nil {
		// In stateless mode no gateway fallback may have been injected.
		root["prompt_cache_key"], _ = json.Marshal(route.chatPrefix)
	}
	if route != nil && route.inheritPrompt && validScopedPromptKey(route.PromptKeyV1) {
		root["prompt_cache_key"], err = json.Marshal(route.PromptKeyV1)
		diag.CacheKeyScoped = true
	} else if key := gjson.ParseBytes(root["prompt_cache_key"]); key.Type == gjson.String && key.String() != "" {
		var scoped string
		var sharedPool string
		sharedActive := false
		if route == nil {
			sharedPool, sharedActive = siwcSharedCacheSessionPoolFromContext(ctx)
			if !sharedActive {
				sharedPool, sharedActive = sharedCacheSessionAccountPool(ctx, nil, account)
			}
		}
		if sharedActive {
			scoped = siwcSharedPromptCacheKey(sharedPool, sharedCacheSessionMergedOwner(owner), key.Str)
		} else {
			scoped = route.scopedPrompt(account.ID(), credential.OwnerID(), owner, key.Str)
		}
		root["prompt_cache_key"], err = json.Marshal(scoped)
		if route != nil {
			route.PromptKeyV1 = scoped
		}
		diag.CacheKeyScoped = true
	} else if key.Exists() && key.Type != gjson.Null && key.Type != gjson.String {
		return siwcStreamWire{}, diag, siwcInvalid("SIWC prompt_cache_key 必须为字符串")
	}
	// Comparison IDs must belong to this caller AND this registration/account.
	// Omitting an unavailable optional comparison never breaks normal inference.
	if ref := gjson.GetBytes(root["prompt_cache_options"], "comparison_response_id"); ref.Exists() {
		cache := getResponseCacheForReplay(siwcHistoryOwner(owner), ref.String())
		var metadata siwcHistoryMetadata
		valid := ref.Type == gjson.String && cache.Kind == responseCacheLookupHit && len(cache.Items) > 0 &&
			json.Unmarshal(cache.Items[0], &metadata) == nil && metadata.Type == siwcHistoryMetadataType &&
			metadata.AccountID == account.ID() && metadata.CredentialOwner == credential.OwnerID()
		if !valid {
			root["prompt_cache_options"], err = sjson.DeleteBytes(root["prompt_cache_options"], "comparison_response_id")
			diag.removedField("prompt_cache_options.comparison_response_id")
		}
	}
	if err != nil {
		return siwcStreamWire{}, diag, err
	}
	diag.sentItems = len(prepared.input)
	if len(history) > 0 && !diag.preserveEncrypted && !diag.hostedWebSearch {
		if upload, ok := splitSIWCHTTPWire(prepared, history); ok {
			return upload, diag, nil
		}
	}
	wire, encodedInput := encodeSIWCObjectWithArray(nil, prepared.fields, "input", prepared.input)
	if diag.nativeSearchResponses && diag.hostedWebSearch && len(contexts) > 0 {
		if binding, _ := contexts[0].Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
			binding.offeredNativeSearch.Store(true)
		}
	}
	// An expired-token retry rebuilds this same request. Keep its confirmed
	// tool correction across that rebuild, scoped to this invocation.
	if diag.hostedWebSearch && len(contexts) > 0 && contexts[0] != nil {
		if state, _ := contexts[0].Value(siwcAttemptStateKey{}).(*siwcAttemptState); state != nil && state.searchRecovery.WebSearchRecovery != "" {
			diag.siwcSearchRecovery = state.searchRecovery
			correction := diag.WebSearchRecovery
			if diag.Native != nil {
				correction = ""
				if diag.Native.TextOnly {
					correction = siwcImageSearchUnavailable
				}
			}
			if fix := repairSIWCSearchFrame(wire, correction, diag.Native != nil); fix != nil {
				wire = fix.frame
				encodedInput = nil // The repair may have rewritten history.
				diag.applySearchRepair(fix)
			}
		}
	}
	if diag.preserveEncrypted {
		// Inspect the actual wire bytes, not the pre-serialization array.
		// Rewrites use the checked whole-envelope reader as before.
		var sent []json.RawMessage
		if encodedInput == nil {
			sent = inputArrayItems(wire)
		} else {
			if !preparedResponseParser.request(encodedInput) {
				return siwcStreamWire{}, diag, encryptedHistoryChanged()
			}
			sent = preparedResponseParser.array(encodedInput)
		}
		if err := checkEncryptedHistory(diag.expectedEncrypted, sent); err != nil {
			return siwcStreamWire{}, diag, err
		}
		diag.expectedEncrypted = nil
		diag.protectedCalls = nil
	}
	return siwcStreamWire{raw: wire}, diag, nil
}

// Protocol headers are synthesized from scratch for inference. Downstream
// response headers use an allowlist too, including only useful retry/usage
// diagnostics and an account/caller-scoped alias for an actual Turn-State.
func siwcResponseHeaders(ctx context.Context, account *auth.Account, source http.Header, success bool) http.Header {
	result := make(http.Header)
	for key, values := range source {
		name := strings.ToLower(key)
		switch name {
		case "content-type", "retry-after", "x-request-id", "x-oai-request-id", "openai-model", "x-openai-model":
			result[key] = append([]string(nil), values...)
		case "content-encoding":
			if !success {
				result[key] = append([]string(nil), values...)
			}
		case "x-codex-turn-state":
			if success && len(values) > 0 {
				if alias, err := maskResponseTurnState(ctx, account, values[0], "siwc.response_header"); err == nil && alias != "" {
					result.Set(codexTurnStateHeader, alias)
				}
			}
		default:
			if strings.HasPrefix(name, "x-ratelimit-") && !rawRelayPrivateHeader(key) {
				result[key] = append([]string(nil), values...)
			}
		}
	}
	return result
}

// The executor supplies validated replay items. Only a compaction trigger needs
// a materialized intermediate body so its existing normalizer can rewrite it.
func prepareSIWCWireItems(ctx context.Context, body []byte, wire []json.RawMessage, previous string, account *auth.Account, credential *auth.SIWCCredentials, owner string, history []json.RawMessage, facts *siwcHistoryRequestFacts) ([]byte, siwcRequestAdaptation, error) {
	var root map[string]json.RawMessage
	if facts != nil && facts.expanded != nil && sameSIWCForwardBuffer(facts.source, body) {
		root = maps.Clone(facts.expanded.fields)
	} else {
		var ok bool
		root, ok = siwcForwardObjectView(ctx, body)
		if !ok {
			return nil, siwcRequestAdaptation{}, siwcInvalid("SIWC 请求必须是 JSON 对象")
		}
	}
	return prepareSIWCExpandedItems(ctx, root, wire, previous, true, account, credential, owner, history)
}

// root is privately owned by this encoding. Only immutable JSON values are
// shared between a WS delta and its possible full HTTP fallback.
func prepareSIWCExpandedItems(ctx context.Context, root map[string]json.RawMessage, wire []json.RawMessage, previous string, websocket bool, account *auth.Account, credential *auth.SIWCCredentials, owner string, history ...[]json.RawMessage) ([]byte, siwcRequestAdaptation, error) {
	w, diag, err := prepareSIWCExpandedWire(ctx, root, wire, previous, websocket, account, credential, owner, nil, history...)
	return w.bytes(), diag, err
}

func prepareSIWCExpandedWire(ctx context.Context, root map[string]json.RawMessage, wire []json.RawMessage, previous string, websocket bool, account *auth.Account, credential *auth.SIWCCredentials, owner string, retained []json.RawMessage, history ...[]json.RawMessage) (siwcStreamWire, siwcRequestAdaptation, error) {
	ctx = withSIWCSelectedAccount(ctx, account)
	for _, raw := range wire {
		if siwcRawHasCompactionTriggerItem(raw) {
			body, diag, err := prepareSIWCAccountRequestContext(ctx, siwcBodyWithInputRoot(root, wire, previous), websocket, account, credential, owner, history...)
			return siwcStreamWire{raw: body}, diag, err
		}
	}
	if previous == "" {
		delete(root, "previous_response_id")
	} else {
		// Live-socket continuation frames carry only the delta; re-injecting a
		// leading developer spec here would duplicate it into the conversation.
		ctx = withSIWCLiveContinuationDelta(ctx)
		root["previous_response_id"], _ = json.Marshal(previous)
	}
	if wire == nil {
		wire = []json.RawMessage{}
	}
	prepared, diag, err := adaptSIWCRequestItems(ctx, nil, root, websocket, isNativeSearchResponses(ctx), wire, history...)
	if err != nil {
		return siwcStreamWire{}, diag, err
	}
	return scopeSIWCAccountWire(prepared, diag, account, credential, owner, retained, ctx)
}

func (r *siwcHTTPRoute) scopedPrompt(accountID int64, grant, owner, seed string) string {
	if r != nil && r.chatPrefix != "" {
		seed = r.chatPrefix
	}
	if r != nil && r.PlusShared {
		if r.sharedChatPromptSeed != "" {
			seed = r.sharedChatPromptSeed
		}
		return siwcSharedPromptCacheKey(r.SharedPool, r.sharedCacheOwner(owner), seed)
	}
	scope, _ := json.Marshal([]string{"siwc-prompt-cache-v1", strconv.FormatInt(accountID, 10), owner, seed})
	mac := hmac.New(sha256.New, []byte(grant))
	_, _ = mac.Write(scope)
	return hex.EncodeToString(mac.Sum(nil))
}
