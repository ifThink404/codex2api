package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// Native capability requests can execute on a temporary borrower. The executor
// owns the upstream ID, whereas the primary owns the conversation. Neither the
// SIWC exemption nor its legacy namespace is a durable identity.
const nativeResponseKind = "native-capability-v1"
const nativeResponseGenerationKey = "native_response_generation"

type nativeResponseAttemptKey struct{}
type nativeResponseAttempt struct {
	root       string
	ownerHash  string
	generation uint64
	executor   int64
}

func (h *Handler) managedPreviousResponse(c *gin.Context, body []byte) bool {
	if h.db == nil {
		return false
	}
	prev := preparationField(c, body, "previous_response_id")
	return prev.Type == gjson.String && h.db.IsManagedCodexResponseID(prev.Str)
}

func bindNativeResponseAttempt(c *gin.Context, owner, executor *auth.Account) {
	if c == nil || c.Request == nil || owner == nil || executor == nil {
		return
	}
	ctx := c.Request.Context()
	if !nativeCapabilityActiveForRequest(ctx) && !isGPT63AstraModel(codexRouteRequestInfo(ctx).Model) {
		return
	}
	generation := c.GetUint64(nativeResponseGenerationKey)
	if epoch := outboundEpochFromContext(ctx); epoch != nil {
		generation = epoch.record.FailoverCount
	} else if state := continuityRequest(c); state != nil && state.Record.AccountID == owner.ID() {
		generation = state.Record.FailoverCount
	}
	// A headerless SW continuation has no native root. Bind only the admitted
	// owner and executor, without creating a native replay capability.
	if b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); b != nil && b.rootlessContinuation {
		ctx = context.WithValue(ctx, siwcPromptEpochKey{}, siwcPromptEpoch(turnStateAccountHash(owner), generation, executor))
		c.Request = c.Request.WithContext(ctx)
	}
	identity := protocolIdentitySession(ctx)
	var root string
	if identity != nil {
		root = identity.root
	} else if b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); b != nil && b.nativeSearchResponses && siwcThreadScope(b.transportScopeKind) {
		// SIWC forward-all omits the native mapper on its ordinary first turn.
		// Its authenticated transport still carries the exact conversation.
		root = sessionAffinityKey(b.session, requestAPIKeyID(c))
	} else {
		return
	}
	attempt := nativeResponseAttempt{root: root, ownerHash: turnStateAccountHash(owner), generation: generation, executor: executor.ID()}
	if identity != nil && nativeCapabilityActiveForRequest(ctx) && responseIdentityFrom(ctx) == nil && identity.previousSIWC == "" {
		ctx = context.WithValue(ctx, responseIdentityKey{}, identity)
	}
	c.Request = c.Request.WithContext(context.WithValue(ctx, nativeResponseAttemptKey{}, attempt))
}

func nativeResponseContext(ctx context.Context, account *auth.Account) context.Context {
	if account == nil || ctx == nil {
		return ctx
	}
	route, ok := ctx.Value(codexExecutionRouteKey{}).(codexExecutionRoute)
	if !ok || route.mode != "native" || route.accountID != account.ID() || !nativeCapabilityActiveForRequest(ctx) {
		return ctx
	}
	ctx = context.WithValue(ctx, requireStreamIdentityKey{}, true)
	if s := protocolIdentitySession(ctx); s != nil && responseIdentityFrom(ctx) == nil {
		ctx = context.WithValue(ctx, responseIdentityKey{}, s)
	}
	return ctx
}

func (s *responseIdentitySession) bindNativeResponseID(ctx context.Context, binding *database.CodexTurnStateBinding) {
	a, ok := ctx.Value(nativeResponseAttemptKey{}).(nativeResponseAttempt)
	if !ok || a.executor != binding.AccountID || !nativeCapabilityActiveForRequest(ctx) {
		return
	}
	route, ok := ctx.Value(codexExecutionRouteKey{}).(codexExecutionRoute)
	if !ok || route.mode != "native" || route.accountID != a.executor {
		return
	}
	binding.Kind = nativeResponseKind
	binding.RootKey = codexIdentityDigest(nativeResponseKind, s.root, a.ownerHash)
	binding.Generation = a.generation
}

func (s *responseIdentitySession) validateNativeResponse(ctx context.Context, keyID int64, r database.CodexResponseIDRecord) string {
	if r.Scope != s.scope {
		return "rejected_scope_mismatch"
	}
	h := s.handler
	allowed := func(a *auth.Account) bool {
		return a != nil && !a.IsRelayStyle() && a.AllowsAPIKey(keyID) && h.store.APIKeyAllowsAccount(keyID, a)
	}
	executor := h.store.FindByID(r.AccountID)
	if !allowed(executor) || r.AccountHash != turnStateAccountHash(executor) {
		return "rejected_account_changed_or_missing"
	}
	owner, generation := executor, uint64(0)
	if s.root != "" {
		entry, known, err := h.readSessionContinuity(ctx, hashRiskIdentity(s.root))
		if err != nil {
			return "rejected_store_unavailable"
		}
		id, live := h.store.LiveSessionAccountID(s.root, time.Now())
		if known {
			if live && id != entry.Record.AccountID {
				return "rejected_owner_conflict"
			}
			id, generation = entry.Record.AccountID, entry.Record.FailoverCount
		} else if !live {
			return "rejected_owner_unavailable"
		}
		owner = h.store.FindByID(id)
	}
	if !allowed(owner) || generation != r.Generation {
		return "rejected_account_changed_or_missing"
	}
	if r.RootKey != codexIdentityDigest(nativeResponseKind, s.root, turnStateAccountHash(owner)) {
		return "rejected_scope_mismatch"
	}
	s.incoming = &r
	s.nativeReplayOwner = owner.ID()
	s.log(responseIdentityEvent{Action: "accepted_native_alias", Alias: r.Alias, AccountID: r.AccountID, Generation: r.Generation})
	return ""
}

// Only authenticated native handles reach this function. Always expand locally:
// a different native account or the SIWC transport cannot consume the real ID.
// Preserve every current input item and never retry with the new message alone.
func expandNativeResponse(c *gin.Context, body []byte) ([]byte, int, string) {
	ctx := c.Request.Context()
	s := protocolIdentitySession(ctx)
	if s == nil {
		return body, 0, ""
	}
	if s.nativeReplayOwner == 0 {
		if s.previousSIWC == "" {
			return body, 0, ""
		}
		return s.expandSIWCForNative(c, body)
	}
	prev := gjson.GetBytes(body, "previous_response_id")
	if s.incoming == nil || prev.Str != s.incoming.Alias || prev.Str == "" {
		return nil, http.StatusConflict, "unverified_previous_response"
	}
	keep := preserveEncryptedItems(ctx)
	if prior, live := s.takeNativeToolTurn(c, body); live {
		if len(prior) == 0 {
			return nil, http.StatusConflict, "missing_required_call_context"
		}
		return s.mergeNativeHistory(c, body, prior, keep)
	}
	lookup := getResponseCacheForReplay
	if keep {
		lookup = getCompleteEncryptedReplay
	}
	snapshot := lookup(s.owner, prev.Str)
	if snapshot.Kind != responseCacheLookupHit {
		status, reason, _ := responseCachePreparationFailure(responsesBodyPreparation{PreviousResponseID: prev.Str, CacheLookup: snapshot, RequiresLocalContext: true})
		if status == 0 {
			status, reason = http.StatusConflict, "missing_required_call_context"
		}
		return nil, status, reason
	}
	return s.mergeNativeHistory(c, body, snapshot.Items, keep)
}

func (s *responseIdentitySession) mergeNativeHistory(c *gin.Context, body []byte, prior []json.RawMessage, keep bool) ([]byte, int, string) {
	ctx := c.Request.Context()
	if len(prior) == 0 {
		return nil, http.StatusConflict, "empty_context"
	}
	root, ok := siwcObjectView(body)
	if !ok {
		return nil, http.StatusConflict, "invalid_current_input"
	}
	var items []json.RawMessage
	if raw := root["input"]; len(raw) > 0 {
		input := gjson.Parse(borrowedJSONString(raw))
		switch {
		case input.IsArray():
			items = responseArrayView(raw)
		case input.Type == gjson.String:
			items = []json.RawMessage{nativeUserInput(raw)}
		default:
			return nil, http.StatusConflict, "invalid_current_input"
		}
	}
	s.nativeReplayOpaque = len(encryptedHistoryItems(prior)) > 0
	if !keep && s.nativeReplayOpaque {
		return nil, http.StatusConflict, "nonportable_encrypted_context"
	}
	if len(items) >= len(prior) && siwcMatchesPrefix(items, siwcItemHashes(prior), siwcCompletedEvidence(prior, nil, 0, true)) {
		prior = nil
	}
	merged := mergeResponsesWSContext(prior, items)
	respCache.mu.RLock()
	cfg := respCache.config
	respCache.mu.RUnlock()
	if len(merged) > cfg.maxItems || responseContextLogicalBytes(merged) > cfg.reconstructMaxBytes {
		return nil, http.StatusConflict, "reconstruction_too_large"
	}
	if !nativeReplayPairsComplete(merged) {
		return nil, http.StatusConflict, "missing_required_call_context"
	}
	expanded := siwcBodyWithInputRoot(root, merged, "")
	c.Request = c.Request.WithContext(withExpandedEncryptedHistory(ctx, expanded))
	return expanded, 0, ""
}

func nativeUserInput(raw []byte) json.RawMessage {
	return append(append([]byte(`{"type":"message","role":"user","content":`), raw...), '}')
}

// A capability response needs message-only snapshots too. Use the existing
// bounded, owner-scoped replay cache and respect an explicit storage opt-out.
func cacheCommittedHTTPResponse(ctx context.Context, owner string, request, upstream []byte, input string, completed []byte, output []json.RawMessage) {
	preserve := preserveEncryptedItems(ctx)
	if nativeCapabilityActiveForRequest(ctx) {
		s := protocolIdentitySession(ctx)
		if s != nil && s.handler != nil && s.handler.db != nil && s.handler.db.IsManagedCodexResponseID(responseIDFromPayload(completed)) {
			if gjson.GetBytes(request, "store").Type == gjson.False {
				return
			}
			markResponsesWSContinuationCapable(owner, request)
			if input == "" {
				input = responsesInputRaw(upstream)
			}
			if gjson.Parse(input).Type == gjson.String {
				input = "[" + string(nativeUserInput([]byte(input))) + "]"
			}
			cacheCommittedWSReplay(owner, input, completed, output, preserve)
			return
		}
	}
	if preserve {
		original := input
		if original == "" {
			original = responsesInputRaw(upstream)
		}
		cacheCompleteEncryptedReplay(owner, original, completed, output)
	}
	cacheCompletedResponseWithOutputItems(owner, []byte(input), completed, output, upstream)
}

func nativeSIWCScope(root, ownerHash string, generation uint64, executor *auth.Account, routeKey string) string {
	return codexIdentityDigest("native-from-siwc-v1", root, ownerHash, strconv.FormatUint(generation, 10), turnStateAccountHash(executor), routeKey)
}

// The reverse transition must consult SIWC's own complete-history metadata.
// Its public response ID is not a native handle. Neither an opaque protocol
// item nor a client-supplied session string can grant access to this snapshot.
func (s *responseIdentitySession) expandSIWCForNative(c *gin.Context, body []byte) ([]byte, int, string) {
	ctx := c.Request.Context()
	if yes, _ := detectNativeCapabilityFor(c, c.Request.Header, trustedRequestedModel(c, ""), "", body); !yes || !s.handler.requestHasNativeCapabilityAccount(c) {
		return body, 0, ""
	}
	b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if b == nil || b.owner != s.owner || b.chat || !siwcThreadScope(b.transportScopeKind) || b.transportSession == "" || s.root == "" || gjson.GetBytes(body, "previous_response_id").Str != s.previousSIWC {
		return nil, http.StatusConflict, "unverified_previous_response"
	}
	lookup := getSIWCHistory(ctx, s.owner, s.previousSIWC)
	if lookup.Kind == responseCacheLookupBackendError {
		return nil, http.StatusServiceUnavailable, "backend_unavailable"
	}
	meta, ok := swReplayMetadata(lookup, true)
	if !ok || meta.HTTPRoute == nil || !meta.HTTPRoute.Strict || meta.HTTPRoute.Chat || meta.HTTPRoute.NativeScope == "" {
		return nil, http.StatusConflict, "unverified_previous_response"
	}
	route := meta.HTTPRoute
	encoded, _ := json.Marshal([]any{s.owner, meta.AccountID, meta.CredentialOwner, b.transportSession, route.Model, false})
	if hashRiskIdentity(string(encoded)) != route.Key {
		return nil, http.StatusConflict, "unverified_previous_response"
	}
	h := s.handler
	ownerID, live := h.store.LiveSessionAccountID(s.root, time.Now())
	entry, known, err := h.readSessionContinuity(ctx, hashRiskIdentity(s.root))
	if err != nil {
		return nil, http.StatusServiceUnavailable, "backend_unavailable"
	}
	generation := uint64(0)
	if known {
		if live && ownerID != entry.Record.AccountID {
			return nil, http.StatusConflict, "owner_conflict"
		}
		ownerID, generation = entry.Record.AccountID, entry.Record.FailoverCount
	}
	owner, executor := h.store.FindByID(ownerID), h.store.FindByID(meta.AccountID)
	keyID := requestAPIKeyID(c)
	for _, a := range []*auth.Account{owner, executor} {
		if a == nil || !a.IsSIWC() || !a.AllowsAPIKey(keyID) || !h.store.APIKeyAllowsAccount(keyID, a) {
			return nil, http.StatusConflict, "owner_conflict"
		}
	}
	if route.NativeScope != nativeSIWCScope(s.root, turnStateAccountHash(owner), generation, executor, route.Key) {
		return nil, http.StatusConflict, "owner_conflict"
	}
	// Native inference and the SIWC grant use different credentials, even
	// when they have the same parent. Never cross-replay encrypted content.
	prior, err := siwcNormalizeReplayItems(lookup.Items[1:], false, nil, nil, true)
	if err != nil {
		return nil, http.StatusConflict, "invalid_history"
	}
	s.nativeReplayOwner = owner.ID()
	c.Request = c.Request.WithContext(context.WithValue(ctx, responseIdentityKey{}, s))
	return s.mergeNativeHistory(c, body, prior, false)
}

func (s *responseIdentitySession) matchesNativeReference(ctx context.Context, a *auth.Account, r database.CodexResponseIDRecord) bool {
	attempt, ok := ctx.Value(nativeResponseAttemptKey{}).(nativeResponseAttempt)
	return ok && nativeCapabilityActiveForRequest(ctx) && a != nil && !a.IsRelayStyle() && attempt.executor == a.ID() &&
		r.AccountID == attempt.executor && r.Scope == s.scope && r.Generation == attempt.generation && r.AccountHash == turnStateAccountHash(a) &&
		r.RootKey == codexIdentityDigest(nativeResponseKind, s.root, attempt.ownerHash)
}

// A call ID does not justify using a result from a different tool protocol.
func nativeReplayPairsComplete(items []json.RawMessage) bool {
	type key struct{ kind, id string }
	calls := make(map[key]bool)
	for _, raw := range items {
		item := gjson.Parse(borrowedJSONString(raw))
		typ := item.Get("type").Str
		kind, call, result := responseContextPairType(typ)
		if !call && !result {
			continue
		}
		id := item.Get("call_id").Str
		if call {
			if id != "" {
				calls[key{kind, id}] = true
			}
			continue
		}
		if responseContextStandaloneFunctionOutput(item) || typ == "tool_search_output" && (item.Get("execution").Str != "client" || id == "") {
			continue
		}
		if !calls[key{kind, id}] {
			return false
		}
	}
	return true
}
