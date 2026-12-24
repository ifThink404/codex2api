package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
)

type siwcContinuationDiagnostic struct {
	ReplayKeyRestored    bool                            `json:"replay_key_restored,omitempty"`
	SummaryKeyRestored   bool                            `json:"summary_key_restored,omitempty"`
	CompactionResume     string                          `json:"compaction_resume,omitempty"`
	SearchProgress       *siwcSearchProgress             `json:"search_progress,omitempty"`
	WebSearchOutcome     string                          `json:"web_search_outcome,omitempty"`
	UnknownSession       *siwcUnknownSessionIdentity     `json:"unknown_session_convergence,omitempty"`
	PreviousResponseHash string                          `json:"previous_response_hash,omitempty"`
	ClientPreviousID     bool                            `json:"client_previous_id,omitempty"`
	WSContSkipReason     string                          `json:"ws_cont_skip_reason,omitempty"`
	TransportScopeKind   string                          `json:"transport_scope_kind,omitempty"`
	TransportScopeHash   string                          `json:"transport_scope_hash,omitempty"`
	CacheSessionHash     string                          `json:"cache_session_hash,omitempty"`
	CacheSessionSource   string                          `json:"cache_session_source,omitempty"`
	CacheSessionPooled   bool                            `json:"cache_session_pooled,omitempty"`
	CacheSessionIDPrefix string                          `json:"cache_session_id_prefix,omitempty"`
	Operation            string                          `json:"operation,omitempty"`
	Agent                *auth.SIWCAgentSelection        `json:"agent,omitempty"`
	Continuation         *siwcPrefixDiagnostic           `json:"continuation,omitempty"`
	Timing               *siwcTimingDiagnostic           `json:"timing,omitempty"`
	Attachments          *siwcAttachmentDiagnostic       `json:"attachments,omitempty"`
	Websocket            *siwcWebsocketDiagnostic        `json:"websocket,omitempty"`
	ConnectionQueue      *siwcConnectionQueueDiagnostic  `json:"connection_queue,omitempty"`
	CacheContext         *siwcCacheContextDiagnostic     `json:"cache_context,omitempty"`
	WSCandidateBytes     int                             `json:"ws_candidate_bytes,omitempty"`
	ConfiguredTransport  string                          `json:"configured_transport,omitempty"`
	TransportDecision    string                          `json:"transport_decision,omitempty"`
	WSMaxPayloadBytes    int                             `json:"ws_max_payload_bytes,omitempty"`
	CredentialRevision   int64                           `json:"credential_revision,omitempty"`
	AuthorizationProfile string                          `json:"authorization_profile,omitempty"`
	PlanUsageGranted     bool                            `json:"plan_usage_granted"`
	Transport            string                          `json:"transport"`
	Result               string                          `json:"result"`
	InputItems           int                             `json:"input_items"`
	SentItems            int                             `json:"sent_items"`
	FullBytes            int                             `json:"full_bytes"`
	SentBytes            int                             `json:"sent_bytes"`
	HistoryRestored      bool                            `json:"history_restored,omitempty"`
	AccountChanged       bool                            `json:"account_changed,omitempty"`
	OpaqueItemsDropped   int                             `json:"opaque_items_dropped,omitempty"`
	ConnectionReused     bool                            `json:"connection_reused,omitempty"`
	Fallback             string                          `json:"fallback,omitempty"`
	HTTPAffinity         *siwcHTTPAffinityDiagnostic     `json:"http_affinity,omitempty"`
	HistoryLookup        string                          `json:"history_lookup,omitempty"`
	HistorySource        string                          `json:"history_source,omitempty"`
	HistoryCache         *siwcHistoryCacheDiagnostic     `json:"history_cache,omitempty"`
	HistoryRestart       string                          `json:"history_restart,omitempty"`
	ContextCleanup       *database.SessionContextCleanup `json:"context_cleanup,omitempty"`
	Adaptation           siwcRequestAdaptation           `json:"adaptation"`

	ReturnedReasoningEffort string `json:"returned_reasoning_effort,omitempty"`
	ReasoningEffortMismatch bool   `json:"reasoning_effort_mismatch,omitempty"`
}

func siwcHistoryOwner(owner string) string { return "siwc:" + owner }

type siwcLossyContinuationKey struct{}

func siwcMayRestartHistory(ctx context.Context) bool {
	allowed, _ := ctx.Value(siwcLossyContinuationKey{}).(bool)
	return allowed && auth.SIWCCapacitySpillover(ctx) && siwcAllowsMissingHistory(ctx)
}

// An explicitly permitted capacity migration may lose unavailable connection
// state. Keep all portable input, including tool calls/results and user text.
func siwcRestartHistory(ctx context.Context, body []byte, input []json.RawMessage, reason string) ([]byte, []json.RawMessage, bool, bool, int, error) {
	out, input, dropped, err := siwcPortableHistory(ctx, body, input)
	recordSIWCHistoryLookup(ctx, "capacity_restart", reason)
	return out, input, false, true, dropped, err
}

func siwcInputItems(body []byte) ([]json.RawMessage, error) {
	root, valid := siwcObjectView(body)
	if !valid {
		return nil, siwcInvalid("SIWC 请求必须是 JSON 对象")
	}
	return siwcInputItemsFromRoot(root)
}

func siwcInputItemsFromRoot(root map[string]json.RawMessage) ([]json.RawMessage, error) {
	rawInput := root["input"]
	if len(rawInput) > 0 && rawInput[0] == '[' {
		return responseArrayView(rawInput), nil
	}
	raw := gjson.ParseBytes(rawInput)
	if !raw.Exists() || raw.Type == gjson.Null {
		return []json.RawMessage{}, nil
	}
	if raw.Type == gjson.String {
		item, _ := json.Marshal(map[string]interface{}{"type": "message", "role": "user", "content": []map[string]string{{"type": "input_text", "text": raw.String()}}})
		return []json.RawMessage{item}, nil
	}
	return nil, siwcInvalid("SIWC input 必须为数组或字符串")
}

// Compare the same item envelope that is actually sent upstream: omit optional
// response IDs and private protocol metadata already stripped by the request
// adapter. call_id, namespace, encrypted content and tool payloads remain intact.
func siwcReplayItems(items []json.RawMessage) ([]json.RawMessage, error) {
	return siwcReplayItemsWithValidation(items, false)
}

// validated is used only for slices taken from a body validated in this call,
// or from json.Unmarshal. Cached history continues through the checked entry.
func siwcReplayItemsWithValidation(items []json.RawMessage, validated bool) ([]json.RawMessage, error) {
	return siwcNormalizeReplayItems(items, validated, nil, nil, false)
}

// A local interned body may recur in many completed turns. Remember only that
// normalizing those exact bytes returned identical bytes. Account and caller
// ownership are checked separately on each lookup and migration.
const (
	siwcReplayUnchecked uint32 = iota
	siwcReplayChecked
	siwcReplayCheckedWithTools
)

func siwcNormalizeReplayItems(items []json.RawMessage, validated bool, blobs []*sharedResponseContextItem, searchDeclared *bool, preserve bool) ([]json.RawMessage, error) {
	out := make([]json.RawMessage, 0, len(items))
	for i, raw := range items {
		if preserve && protectedEncryptedItem(raw) {
			if err := validateSWEncryptedEnvelope(raw); err != nil {
				return nil, err
			}
			out = append(out, raw)
			continue
		}
		var blob *sharedResponseContextItem
		if i < len(blobs) && blobs[i] != nil && sameSIWCForwardBuffer(raw, blobs[i].body) {
			blob = blobs[i]
			if state := blob.replayState.Load(); state != siwcReplayUnchecked {
				if searchDeclared != nil && !*searchDeclared && state == siwcReplayCheckedWithTools {
					item, _ := siwcValidatedObjectView(raw)
					*searchDeclared = siwcItemDeclaresWebSearch(item)
				}
				out = append(out, raw)
				continue
			}
		}
		var item map[string]json.RawMessage
		var valid bool
		if validated {
			item, valid = siwcValidatedObjectView(raw)
		} else {
			item, valid = siwcObjectView(raw)
		}
		if !valid {
			return nil, siwcInvalid("SIWC 历史条目无效")
		}
		if searchDeclared != nil && !*searchDeclared {
			*searchDeclared = siwcItemDeclaresWebSearch(item)
		}
		if string(item["type"]) == `"item_reference"` {
			return nil, siwcInvalid("SIWC 需要完整工具与消息条目，不能只传 item_reference")
		}
		// The wire adapter matches readable task copies by identity even when
		// tools, user turns or a previous_response_id separate the two items.
		if preserve && item["id"] != nil && sessionContextValue(item["type"]).Str == "agent_message" {
			// The unprotected normalizer must still strip this ID.
			blob = nil
		} else {
			delete(item, "id")
		}
		for key := range item {
			if siwcPrivateProtocolField(key) || isTurnStateField(key) || isTurnStateContainer(key) {
				delete(item, key)
			}
		}
		b, err := marshalSIWCReplayItem(item, len(raw), raw)
		if err != nil {
			return nil, err
		}
		if blob != nil && bytes.Equal(raw, b) {
			state := siwcReplayChecked
			if len(item["tools"]) != 0 {
				state = siwcReplayCheckedWithTools
			}
			blob.replayState.Store(state)
		}
		out = append(out, b)
	}
	return out, nil
}

func siwcItemHashes(items []json.RawMessage) [][32]byte {
	out := make([][32]byte, len(items))
	for i, item := range items {
		out[i] = sha256.Sum256(item)
	}
	return out
}

func siwcMatchesPrefix(input []json.RawMessage, prefix [][32]byte, evidence []siwcItemEvidence) bool {
	matched, _ := siwcComparePrefix(input, prefix, evidence, true)
	return matched
}

func siwcBodyWithInput(body []byte, items []json.RawMessage, previous string) ([]byte, error) {
	root, valid := siwcObjectView(body)
	if !valid {
		return nil, siwcInvalid("SIWC 请求必须是 JSON 对象")
	}
	return siwcBodyWithInputRoot(root, items, previous), nil
}

// root is a private, validated view; replacing entries does not mutate body.
func siwcBodyWithInputRoot(root map[string]json.RawMessage, items []json.RawMessage, previous string) []byte {
	if previous == "" {
		delete(root, "previous_response_id")
	} else {
		root["previous_response_id"], _ = json.Marshal(previous)
	}
	return (&siwcPreparedRequest{fields: root, input: items}).marshal()
}

// Explicit previous IDs expand from an owner-scoped cache; unowned IDs cannot
// read another user's history. Full-history callers do not need a cache entry.
func siwcExpandHistory(ctx context.Context, owner string, body []byte, accountID int64, credentialOwner string, facts ...*siwcHistoryRequestFacts) ([]byte, []json.RawMessage, bool, bool, int, error) {
	var incoming *siwcInboundEnvelope
	if len(facts) != 0 && facts[0] != nil {
		incoming = facts[0].incoming
	}
	root, input, err := incoming.historyInput(ctx, body)
	if err != nil {
		return nil, nil, false, false, 0, err
	}
	originalItems := input
	previous := strings.TrimSpace(gjson.ParseBytes(root["previous_response_id"]).String())
	if route := siwcHTTPRouteFrom(ctx); route != nil {
		var prompt siwcHistoryRequestFacts
		prompt.observePrompt(ctx, root)
		route.implicitPrompt = prompt.implicitPrompt
		route.hintsBlocked = prompt.prewarm
		if previous != "" {
			route.inheritPrompt = prompt.implicitPrompt
		}
		if len(facts) > 0 && facts[0] != nil {
			facts[0].promptSeed = prompt.promptSeed
			facts[0].implicitPrompt = prompt.implicitPrompt
			facts[0].prewarm = prompt.prewarm
		}
	}
	tryLiveSocket := false
	if len(facts) > 0 && facts[0] != nil {
		facts[0].originalItems = originalItems
		facts[0].previousID = previous
		_, facts[0].conversation = root["conversation"]
		tryLiveSocket = facts[0].tryLiveSocket
	}
	var searchDeclared *bool
	if len(facts) != 0 && facts[0] != nil && facts[0].inspectSearch {
		// Read the fields we already parsed. Never scan message text for tool names.
		searchAllowed, _ := (siwcSearchToolSet{hosted: true}).selection(root["tool_choice"])
		if searchAllowed {
			searchDeclared = &facts[0].searchDeclared
			*searchDeclared = declaresSIWCWebSearch(gjson.Parse(borrowedJSONString(root["tools"])), 0)
		}
	}
	input, err = siwcNormalizeReplayItems(input, true, nil, searchDeclared, preserveEncryptedItems(ctx))
	if err != nil {
		if siwcLossyMigration(ctx) {
			// Old item_reference envelopes cannot hydrate across a route/group
			// migration. The schema-aware cleaner preserves any readable input.
			return siwcRestartHistory(ctx, body, originalItems, "migration_references")
		}
		return nil, nil, false, false, 0, err
	}
	restored := false
	changed, dropped := false, 0
	// A short continuation can restore a large transcript. Keep the validated
	// fields until transport selection so a live delta need not serialize it.
	deferEncoding := len(facts) != 0 && facts[0] != nil && facts[0].deferEncoding && (len(body) >= responseProjectionMinBytes || previous != "")
	if _, hasPreviousField := root["previous_response_id"]; !deferEncoding && !hasPreviousField {
		rawInput := bytes.TrimSpace(root["input"])
		if len(rawInput) > 0 && rawInput[0] == '[' && siwcReplayInputUnchanged(originalItems, input) &&
			siwcReplayArrayAlreadyCanonical(input, rawInput) && siwcReplayObjectAlreadyCanonical(root, body) {
			// The adapter will read the same validated envelopes. Preserve the
			// immutable request instead of copying its full history before I/O.
			return body, input, false, false, 0, nil
		}
	}
	if previous != "" {
		cached := getSIWCHistory(ctx, owner, previous)
		if cached.Kind != responseCacheLookupHit || len(cached.Items) == 0 {
			if !tryLiveSocket && siwcMayRestartHistory(ctx) {
				return siwcRestartHistory(ctx, body, input, "history_unavailable")
			}
			return nil, input, false, false, 0, siwcContextUnavailable()
		}
		metadata, valid := swReplayMetadata(cached, preserveEncryptedItems(ctx))
		if !valid {
			recordSIWCHistoryLookup(ctx, "incomplete_metadata", "")
			if !tryLiveSocket && siwcMayRestartHistory(ctx) {
				return siwcRestartHistory(ctx, body, input, "incomplete_metadata")
			}
			return nil, input, false, false, 0, siwcContextUnavailable()
		}
		changed = metadata.AccountID != accountID || metadata.CredentialOwner != credentialOwner
		restoreSIWCHTTPRoute(ctx, metadata, owner, changed)
		blobs := cached.localBlobs
		if len(blobs) != 0 {
			blobs = blobs[1:] // The first item holds the ownership metadata.
		}
		history, err := siwcNormalizeReplayItems(cached.Items[1:], false, blobs, searchDeclared, preserveEncryptedItems(ctx))
		if err != nil {
			return nil, nil, false, false, 0, err
		}
		if !changed && len(facts) > 0 && facts[0] != nil {
			facts[0].ownedHistory = history
		}
		// Some callers send both a previous ID and complete replay. Do not
		// duplicate the transcript when its prefix is already present.
		matches := false
		if len(input) >= len(history) {
			route, prior := siwcHTTPRouteFrom(ctx), metadata.HTTPRoute
			allowCallProof := !changed && !siwcAgentChanged(ctx) && route != nil && !route.Chat && prior != nil &&
				route.Key != "" && route.Key == prior.Key && route.PromptOwnerV1 == prior.PromptOwnerV1 && route.NativeScope == prior.NativeScope &&
				route.PlusShared == prior.PlusShared && route.SharedPool == prior.SharedPool && !route.hintsBlocked
			matches, _ = siwcCompareReplayPrefix(input, siwcItemHashes(history), siwcCompletedEvidence(history, nil, 0, true), allowCallProof, nil, true)
		}
		if !matches {
			if len(facts) > 0 && facts[0] != nil && preserveEncryptedItems(ctx) {
				route, prior := siwcHTTPRouteFrom(ctx), metadata.HTTPRoute
				strict := route != nil && route.Strict || prior != nil && prior.Strict
				if changed || strict && (route == nil || prior == nil || prior.Key != route.Key) {
					facts[0].unverifiedTaskIDs = swOverlappingTaskIDs(history, input)
				}
			}
			if len(facts) > 0 && facts[0] != nil {
				facts[0].cachedPrefix = len(history)
			}
			input = append(history, input...)
		}
		restored = true
	}
	if changed {
		// Registration/account changes invalidate every account-bound protocol
		// item, including encrypted agent messages and function outputs.
		out, portable, omitted, err := siwcPortableHistory(ctx, body, input)
		return out, portable, restored, changed, omitted, err
	}
	if deferEncoding {
		delete(root, "previous_response_id")
		facts[0].source = body
		facts[0].expanded = &siwcPreparedRequest{fields: root, input: input}
		return nil, input, restored, false, 0, nil
	}
	return siwcBodyWithInputRoot(root, input, ""), input, restored, changed, dropped, nil
}

func siwcReplayInputUnchanged(before, after []json.RawMessage) bool {
	if len(before) != len(after) {
		return false
	}
	for i := range before {
		if !bytes.Equal(before[i], after[i]) {
			return false
		}
	}
	return true
}

func siwcPortableHistory(ctx context.Context, body []byte, input []json.RawMessage) ([]byte, []json.RawMessage, int, error) {
	return prepareSIWCPortableHistory(ctx, body, input, nil)
}

func prepareSIWCPortableHistory(ctx context.Context, body []byte, input []json.RawMessage, expanded *siwcPreparedRequest) ([]byte, []json.RawMessage, int, error) {
	preserve := preserveEncryptedItems(ctx)
	if !preserve {
		// On a verified full replay, the current request's explicit OFF setting
		// restores standard stripping even if an older segment preserved input.
		policy, bound := ctx.Value(encryptedInputPolicyKey{}).(encryptedInputPolicy)
		if !siwcAllowsMissingHistory(ctx) && !(bound && !policy.enabled) {
			return nil, nil, 0, siwcContextUnavailable()
		}
	}
	var full []byte
	var err error
	if expanded != nil {
		// Reuse the executor's private fields including the staged tier.
		// The restart cleaner below validates the complete serialized document.
		full = siwcBodyWithInputRoot(expanded.fields, input, "")
	} else {
		full, err = siwcBodyWithInput(body, input, "")
		if err != nil {
			return nil, nil, 0, err
		}
	}
	if preserve {
		full, _, _, err = cleanSessionRestartContextWithRecovery(nil, full, nil, sessionRestartOptions{keepCipher: true})
		if err != nil {
			return nil, nil, 0, err
		}
		kept, err := siwcInputItems(full)
		return full, kept, 0, err
	}
	// Use the same schema-aware scrubber as account failover. No old token is
	// proven for the new registration; nested business JSON remains untouched.
	full, _, cleanup, err := cleanSessionRestartContextWithRecovery(nil, full, nil, sessionRestartOptions{})
	if err != nil {
		return nil, nil, 0, err
	}
	cleanup.Phase = "outbound"
	if fallback := relaxedAccountFallbackFromContext(ctx); fallback != nil {
		fallback.Cleanup = cleanup
	}
	UpstreamTransportObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
		if d.SIWC == nil {
			d.SIWC = &siwcContinuationDiagnostic{}
		}
		d.SIWC.ContextCleanup = cleanup
	})
	dropped := cleanup.Removed["reasoning"] + cleanup.Removed["compaction"] + cleanup.Removed["encrypted_content"]
	if cleanup.EncryptedContext != nil {
		dropped += cleanup.EncryptedContext.OmittedParts
	}
	// The scrubber has already validated the whole synthesized input. Only
	// its returned object is trusted here, never caller-supplied raw items.
	root, _ := siwcValidatedObjectView(full)
	kept, err := siwcInputItemsFromRoot(root)
	return full, kept, dropped, err
}

// Only invoked for a lossy fallback, using history already loaded and checked
// against both account and registration. Ordinary successful requests do not
// build a second proof index. Keep the index bounded and retain no ciphertext.
func siwcHistoryTokenVerifier(history []json.RawMessage) sessionContextTokenVerifier {
	if len(history) == 0 {
		return nil
	}
	known := make(map[encryptedDigest]struct{})
	for _, raw := range history {
		visitEncryptedItem(gjson.ParseBytes(raw), func(_ string, token string) {
			if len(known) < 4096 {
				known[encryptedProtocolDigest("encrypted_content", token)] = struct{}{}
			}
		})
	}
	return func(kind, token string) bool {
		if kind != "encrypted_content" {
			return false
		}
		_, ok := known[encryptedProtocolDigest(kind, token)]
		return ok
	}
}

func siwcContextUnavailable() *Error {
	return &Error{HTTPStatus: 400, Type: ErrorTypeInvalidRequest, Code: "siwc_response_context_unavailable", Message: "SIWC 的响应历史及原连接已不可用，请携带完整 input 历史继续。"}
}

func siwcLossyMigration(ctx context.Context) bool {
	epoch := outboundEpochFromContext(ctx)
	if epoch == nil || epoch.record.UpstreamMode != "siwc" || !epoch.record.LossyContextRestart {
		return false
	}
	if policy, ok := ctx.Value(encryptedInputPolicyKey{}).(encryptedInputPolicy); ok {
		return !policy.enabled
	}
	return !PreserveSessionInput(ctx)
}

func siwcAllowsMissingHistory(ctx context.Context) bool {
	if preserveEncryptedItems(ctx) || PreserveSessionInput(ctx) {
		return false
	}
	fallback := relaxedAccountFallbackFromContext(ctx)
	return fallback == nil || !fallback.preserveInput
}

func canRebuildSIWCMissingHistory(ctx context.Context, input []json.RawMessage, cause error) bool {
	var failure *Error
	return input != nil && errors.As(cause, &failure) && failure.Code == "siwc_response_context_unavailable" && siwcAllowsMissingHistory(ctx)
}

// Called only after a real cache miss and an unavailable/rejected live socket,
// or when HTTP cannot resume that socket. Never probe or change accounts here.
func rebuildSIWCMissingHistory(ctx context.Context, body []byte, input []json.RawMessage, cause error) ([]byte, []json.RawMessage, *database.SessionContextCleanup, error) {
	if !canRebuildSIWCMissingHistory(ctx, input, cause) {
		return nil, nil, nil, cause
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	full, err := siwcBodyWithInput(body, input, "")
	if err != nil {
		return nil, nil, nil, err
	}
	full, _, cleanup, err := cleanSessionRestartContextWithRecovery(nil, full, nil, sessionRestartOptions{})
	if err != nil {
		return nil, nil, cleanup, err
	}
	items, err := siwcInputItems(full)
	cleanup.Phase = "outbound"
	return full, items, cleanup, err
}

// Keep the envelope type backward compatible for rolling upgrades. Old entries
// have no item count; new entries always include one to detect partial history.
const siwcHistoryMetadataType = "_codex2api_siwc_history_v1"

// Old entries stored client identifiers directly. Read them in the same
// metadata decode and scope them before they can reach a request or socket.
type siwcCachedHTTPRoute struct {
	siwcHTTPRoute
	LegacySessionID string `json:"session_id,omitempty"`
	LegacyThreadID  string `json:"thread_id,omitempty"`
}

type siwcHistoryMetadata struct {
	Type            string               `json:"type"`
	AccountID       int64                `json:"account_id"`
	CredentialOwner string               `json:"credential_owner"`
	PreservedInput  bool                 `json:"preserved_input,omitempty"`
	Items           *int                 `json:"items,omitempty"`
	HTTPRoute       *siwcCachedHTTPRoute `json:"http_route,omitempty"`
}

// Callers fetch the snapshot in the authenticated caller's namespace.
// The producer identity and item count establish replay eligibility. The
// optional preserve flag describes the writer, including during rolling upgrades.
func swReplayMetadata(snapshot responseCacheLookupResult, requireComplete bool) (siwcHistoryMetadata, bool) {
	var meta siwcHistoryMetadata
	if snapshot.Kind != responseCacheLookupHit || len(snapshot.Items) == 0 ||
		json.Unmarshal(snapshot.Items[0], &meta) != nil || meta.Type != siwcHistoryMetadataType ||
		meta.Items != nil && *meta.Items != len(snapshot.Items)-1 {
		return meta, false
	}
	return meta, !requireComplete || meta.Items != nil && meta.AccountID > 0 && meta.CredentialOwner != ""
}

func siwcCompletedHistory(ctx context.Context, input []json.RawMessage, event []byte) (string, []json.RawMessage, error) {
	if gjson.GetBytes(event, "type").String() != "response.completed" {
		return "", nil, nil
	}
	response := gjson.GetBytes(event, "response")
	id := response.Get("id").String()
	if id == "" {
		return "", nil, fmt.Errorf("SIWC completed response missing id")
	}
	var output []json.RawMessage
	if raw := response.Get("output"); raw.IsArray() {
		if err := json.Unmarshal([]byte(raw.Raw), &output); err != nil {
			return "", nil, err
		}
		if start := siwcCompactionOutputStart(raw); start >= 0 {
			// The encrypted item is the replacement history. Keeping the old
			// trigger would either compact again or fail its final-item rule.
			input, output = nil, output[start:]
		}
	}
	output, err := siwcNormalizeReplayItems(output, true, nil, nil, preserveEncryptedItems(ctx))
	if err != nil {
		return "", nil, err
	}
	history := make([]json.RawMessage, 0, len(input)+len(output))
	// Copy references to immutable RawMessage buffers; the shared cache owns
	// admission/budgets rather than each connection retaining large attachments.
	history = append(history, input...)
	history = append(history, output...)
	return id, history, nil
}

func siwcCacheCompleted(ctx context.Context, owner string, accountID int64, credentialOwner string, input []json.RawMessage, event []byte, baseHashes [][32]byte) (string, [][32]byte, error) {
	return siwcCacheCompletedWithHashes(ctx, owner, accountID, credentialOwner, input, event, baseHashes, true)
}

func siwcCacheCompletedWithHashes(ctx context.Context, owner string, accountID int64, credentialOwner string, input []json.RawMessage, event []byte, baseHashes [][32]byte, needHashes bool, cacheRetained ...*bool) (string, [][32]byte, error) {
	if len(cacheRetained) > 0 && cacheRetained[0] != nil {
		*cacheRetained[0] = false
	}
	id, history, err := siwcCompletedHistory(ctx, input, event)
	if err != nil || id == "" {
		return id, nil, err
	}
	rememberSIWCMigratedOutputTokens(ctx, owner, accountID, credentialOwner, event)
	if siwcCompactionOutputStart(gjson.GetBytes(event, "response.output")) >= 0 {
		// Even a live-only WS delta now has complete, portable-to-HTTP history
		// under this same credential. Do not prepend pre-compaction hashes.
		baseHashes = nil
	}
	var cachedHashes [][32]byte
	if baseHashes == nil {
		cacheOwner := siwcHistoryOwner(owner)
		count := len(history)
		meta := siwcHistoryMetadata{Type: siwcHistoryMetadataType, AccountID: accountID, CredentialOwner: credentialOwner, Items: &count, PreservedInput: preserveEncryptedItems(ctx)}
		// Keep the cache session even before fallback, including HTTP-only
		// clients that continue using previous_response_id without headers.
		if route := siwcHTTPRouteFrom(ctx); route != nil {
			meta.HTTPRoute = &siwcCachedHTTPRoute{siwcHTTPRoute: *route}
		}
		metadata, _ := json.Marshal(meta)
		markResponseCacheChainOwnerIfOnDemand(cacheOwner)
		stored, hashes := storeSIWCHistory(ctx, cacheOwner, id, append([]json.RawMessage{metadata}, history...))
		if len(hashes) == len(history)+1 {
			cachedHashes = hashes[1:]
			// Reuse admission's existing digests, including when HTTP does
			// not need connection-local prefix hashes.
			if r := siwcHTTPRouteFrom(ctx); r != nil && r.trackReplayPrompt {
				if b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); b != nil && b.executor != nil {
					b.executor.rememberReplayPrompt(ctx, r, history, len(input), cachedHashes)
				}
			}
		}
		recordSIWCHistoryCache(ctx, stored)
		if len(cacheRetained) > 0 && cacheRetained[0] != nil {
			*cacheRetained[0] = stored.Result == "saved"
		}
	} else {
		recordSIWCHistoryCache(ctx, siwcHistoryCacheDiagnostic{Result: "live_connection_only"})
	}
	// A live WS can continue without a retained full body. Do not mislabel a
	// delta as complete history in the HTTP replay cache.
	// HTTP has no live WS prefix state and discards these hashes. Its full
	// continuation history is still committed above before the terminal event.
	if !needHashes || baseHashes != nil && len(baseHashes) == 0 || len(baseHashes)+len(history) > siwcHistoryMaxItems {
		return id, nil, nil
	}
	if cachedHashes != nil {
		return id, cachedHashes, nil
	}
	hashes := siwcItemHashes(history)
	if len(baseHashes) != 0 {
		hashes = append(append(make([][32]byte, 0, len(baseHashes)+len(hashes)), baseHashes...), hashes...)
	}
	return id, hashes, nil
}

func siwcSSEFrame(event string, data []byte) []byte {
	return appendSIWCSSEFrame(make([]byte, 0, len(data)+len(event)+16), event, data)
}

// A pipe write blocks until the reader has consumed the complete slice.
// Reuse storage only inside that one producer and never retain large frames.
type siwcPipeFrame []byte

func (scratch *siwcPipeFrame) write(writer *io.PipeWriter, event string, data []byte) error {
	if len(data)+len(event) > 4096 || bytes.IndexByte(data, '\n') >= 0 {
		_, err := writer.Write(siwcSSEFrame(event, data))
		return err
	}
	*scratch = appendSIWCSSEFrame((*scratch)[:0], event, data)
	_, err := writer.Write(*scratch)
	return err
}

func appendSIWCSSEFrame(frame []byte, event string, data []byte) []byte {
	if event != "" {
		frame = append(frame, "event: "...)
		frame = append(frame, event...)
		frame = append(frame, '\n')
	}
	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		frame = append(frame, "data: "...)
		frame = append(frame, line...)
		frame = append(frame, '\n')
	}
	return append(frame, '\n')
}
