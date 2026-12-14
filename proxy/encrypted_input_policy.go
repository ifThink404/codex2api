package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// Bound once per HTTP request or response.create frame. The protected items
// borrow the validated request bytes and are never shared between callers.
type encryptedInputPolicyKey struct{}
type encryptedInputPolicy struct {
	enabled       bool
	readableTools bool
	items         []json.RawMessage
}

func bindEncryptedInputPolicy(c *gin.Context, body []byte) {
	policy := currentEncryptedInputPolicy()
	if policy.enabled {
		policy.items = encryptedHistoryItems(inputArrayItems(body))
	}
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), encryptedInputPolicyKey{}, policy))
}

func currentEncryptedInputPolicy() encryptedInputPolicy {
	settings := currentRuntimeSettings()
	return encryptedInputPolicy{
		enabled:       settings.CodexSessionFailoverPreserveInput,
		readableTools: settings.SIWCReadableToolResults && !settings.CodexSessionFailoverPreserveInput,
	}
}

func requestEncryptedInputPolicy(ctx context.Context) encryptedInputPolicy {
	if ctx != nil {
		if policy, ok := ctx.Value(encryptedInputPolicyKey{}).(encryptedInputPolicy); ok {
			return policy
		}
	}
	return currentEncryptedInputPolicy()
}

func preserveEncryptedItems(ctx context.Context) bool {
	return requestEncryptedInputPolicy(ctx).enabled
}

func inputArrayItems(body []byte) []json.RawMessage {
	input := gjson.Get(borrowedJSONString(body), "input")
	if !input.IsArray() {
		return nil
	}
	if input.Index < 0 || input.Index+len(input.Raw) > len(body) {
		return nil
	}
	raw := body[input.Index : input.Index+len(input.Raw)]
	if !json.Valid(raw) {
		return nil
	}
	return responseArrayView(raw)
}

// Inspect only protocol carriers. An object returned by a tool can contain
// arbitrary application keys, including a field named encrypted_content.
func protectedEncryptedItem(raw json.RawMessage) bool {
	// Both supported carriers require an ASCII "encrypted_*" field.
	// An escaped ASCII letter in a JSON key always contains a \u00
	// escape. Ambiguous or positive cases still use the full parser below.
	if len(raw) >= 192 && !bytes.Contains(raw, []byte(`"encrypted_`)) && !bytes.Contains(raw, []byte(`\u00`)) {
		return false
	}
	item := gjson.Parse(borrowedJSONString(raw))
	kind := item.Get("type").Str
	if kind == "function_call" || kind == "custom_tool_call" {
		fields := item.Get("encrypted_function_args")
		if fields.IsArray() && len(fields.Array()) > 0 {
			return true
		}
	}
	if kind != "reasoning" && !isEncryptedCompactionItemType(kind) && kind != "agent_message" && !siwcToolResultType(kind) && kind != "function_call" && kind != "custom_tool_call" {
		return false
	}
	if token := item.Get("encrypted_content"); token.Type == gjson.String && token.Str != "" {
		if isEncryptedCompactionItemType(kind) {
			if database.IsGatewayCompactionState(token.Str) {
				return false
			}
			if strings.HasPrefix(token.Str, portableCompactionEnvelopePrefix) {
				_, portable := decodePortableCompactionSummary(token.Str)
				return !portable
			}
		}
		return true
	}
	field := "content"
	if siwcToolResultType(kind) {
		field = "output"
	} else if kind != "agent_message" {
		return false
	}
	parts := item.Get(field)
	if parts.IsArray() {
		for _, part := range parts.Array() {
			if part.Get("type").Str == "encrypted_content" && part.Get("encrypted_content").Str != "" {
				return true
			}
		}
	}
	return false
}

func encryptedHistoryItems(items []json.RawMessage) []json.RawMessage {
	var protected []json.RawMessage
	for _, item := range items {
		if protectedEncryptedItem(item) {
			protected = append(protected, item)
		}
	}
	return protected
}

// The legacy Responses adapters edit map objects in place. Keep protected
// protocol items as raw JSON throughout those passes, including large numbers.
func keepEncryptedJSON(body map[string]any, raw []json.RawMessage) {
	items, ok := body["input"].([]any)
	if !ok || len(items) != len(raw) {
		return
	}
	for i, item := range raw {
		if protectedEncryptedItem(item) {
			items[i] = item
		}
	}
}

func sameHistoryItem(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	var left, right any
	x, y := json.NewDecoder(bytes.NewReader(a)), json.NewDecoder(bytes.NewReader(b))
	x.UseNumber()
	y.UseNumber()
	return x.Decode(&left) == nil && y.Decode(&right) == nil && reflect.DeepEqual(left, right)
}

func checkEncryptedHistory(want, items []json.RawMessage) error {
	got := encryptedHistoryItems(items)
	if len(got) == len(want) {
		for i := range want {
			if !sameHistoryItem(want[i], got[i]) {
				return encryptedHistoryChanged()
			}
		}
		return nil
	}
	return encryptedHistoryChanged()
}

func encryptedHistoryChanged() error {
	return preserveInputError("完整保留 input 模式检测到加密历史项被修改，已停止发送。")
}

func checkRequestEncryptedHistory(ctx context.Context, body []byte, native bool) error {
	if ctx == nil {
		return nil
	}
	policy, ok := ctx.Value(encryptedInputPolicyKey{}).(encryptedInputPolicy)
	if !ok || !policy.enabled {
		return nil
	}
	want := policy.items
	if native && !gjson.GetBytes(body, "previous_response_id").Exists() {
		if replay, _ := ctx.Value(preservedInputReplayKey{}).(*preservedInputReplay); replay != nil {
			want = encryptedHistoryItems(responseArrayView(replay.expanded))
		}
	}
	return checkEncryptedHistory(want, inputArrayItems(body))
}

// A native WS continuation can expand into a full HTTP request. The replay
// source already checked the caller's cache; validate the full set at send.
func withExpandedEncryptedHistory(ctx context.Context, expanded []byte) context.Context {
	policy, ok := ctx.Value(encryptedInputPolicyKey{}).(encryptedInputPolicy)
	if !ok || !policy.enabled {
		return ctx
	}
	policy.items = encryptedHistoryItems(inputArrayItems(expanded))
	return context.WithValue(ctx, encryptedInputPolicyKey{}, policy)
}

func (diag *siwcRequestAdaptation) keepsEncrypted(raw json.RawMessage) bool {
	return diag.preserveEncrypted && protectedEncryptedItem(raw)
}

func protectedEncryptedCallIDs(items []json.RawMessage, history [][]json.RawMessage) map[string]bool {
	var ids map[string]bool
	collect := func(raw json.RawMessage) {
		if id := siwcDeveloperCallID(raw, true); id != "" {
			if ids == nil {
				ids = make(map[string]bool)
			}
			ids[id] = true
		}
	}
	for _, item := range items {
		collect(item)
	}
	for _, group := range history {
		for _, item := range group {
			if protectedEncryptedItem(item) {
				collect(item)
			}
		}
	}
	return ids
}

// These are history values inside a typed encrypted item. They never select
// an upstream account, session or connection.
func encryptedItemIdentity(key string) bool {
	switch privacyField(key) {
	case "sessionid", "threadid", "turnid", "rootturnid", "parentturnid", "parentthreadid", "forkedfromthreadid", "contextwindowid", "windowid", "windownumber", "responseid", "conversationid", "internalchatmessagemetadatapassthrough", "metadata":
		return true
	}
	return false
}

func validateEncryptedExtension(value gjson.Result, depth int) error {
	if depth > 64 {
		return siwcInvalid("加密历史项元数据嵌套过深。")
	}
	var err error
	value.ForEach(func(key, child gjson.Result) bool {
		if key.Type == gjson.String && !encryptedItemIdentity(key.Str) && (siwcPrivateProtocolField(key.Str) || isTurnStateContainer(key.Str) || isTurnStateField(key.Str)) {
			err = siwcInvalid("加密历史项元数据包含不能转发的控制字段。")
		} else if child.IsArray() || child.IsObject() {
			err = validateEncryptedExtension(child, depth+1)
		}
		return err == nil
	})
	return err
}

func validateSWEncryptedEnvelope(item json.RawMessage) error {
	if !json.Valid(item) || responseJSONKind(item) != '{' {
		return siwcInvalid("加密历史项格式无效。")
	}
	object, duplicates := responseObjectView(item)
	if duplicates {
		return siwcInvalid("加密历史项包含重复字段，请提供完整且无歧义的输入。")
	}
	kind := sessionContextValue(object["type"]).Str
	for key, value := range object {
		if !responseOpaquePayloadField(kind, key) && (responseJSONKind(value) == '{' || responseJSONKind(value) == '[') {
			if err := validateEncryptedExtension(gjson.Parse(borrowedJSONString(value)), 0); err != nil {
				return err
			}
		}
		if !encryptedItemIdentity(key) && (siwcPrivateProtocolField(key) || isTurnStateField(key) || isTurnStateContainer(key)) {
			return siwcInvalid("加密历史项含旧会话控制字段，无法原样转发。")
		}
	}
	return nil
}

// Admission on the parent account runs before a new SW registration is
// selected. Only the old owner's complete, caller-scoped cache can turn a
// continuation handle into a replayable admission body.
func swFailoverReplayPreview(c *gin.Context, previousAccount int64, body []byte) ([]byte, error) {
	previous := gjson.GetBytes(body, "previous_response_id").Str
	if previous == "" {
		return body, nil
	}
	ctx := c.Request.Context()
	owner := responseCacheOwnerForRequest(c, requestAPIKeyID(c))
	cache := getSIWCHistory(ctx, owner, previous)
	meta, valid := swReplayMetadata(cache, true)
	if !valid || meta.AccountID != previousAccount {
		return nil, siwcContextUnavailable()
	}
	full, _, _, _, _, err := siwcExpandHistory(ctx, owner, body, previousAccount, meta.CredentialOwner)
	return full, err
}

// Keep legacy readers and their filtering unchanged. A protected reader may
// only consume a snapshot that a protected writer recorded in full. The count
// also fences a tail-trimmed L1/L2 entry after a capacity configuration change.
func getCompleteEncryptedReplay(owner, id string) responseCacheLookupResult {
	result := getResponseCacheForReplay("protected-responses:"+owner, id)
	if result.Kind != responseCacheLookupHit {
		return result
	}
	if len(result.Items) == 0 || string(result.Items[0]) != strconv.Itoa(len(result.Items)-1) {
		return responseCacheLookupResult{Kind: responseCacheLookupReconstructionTooLarge, Source: result.Source}
	}
	result.Items = result.Items[1:]
	return result
}

func cacheCompleteEncryptedReplay(owner, input string, completed []byte, outputs []json.RawMessage) {
	id := gjson.GetBytes(completed, "response.id").Str
	if id == "" || input == "" {
		return
	}
	var items []json.RawMessage
	if err := json.Unmarshal([]byte(input), &items); err != nil || items == nil {
		return
	}
	terminal := gjson.GetBytes(completed, "response.output")
	if terminal.IsArray() && len(terminal.Array()) >= len(outputs) {
		outputs = responseArrayView([]byte(terminal.Raw))
	}
	items = append(items, outputs...)
	key := "protected-responses:" + owner
	respCache.mu.RLock()
	cfg := respCache.config
	respCache.mu.RUnlock()
	if len(items)+1 > cfg.maxItems || responseContextLogicalBytes(items) > cfg.reconstructMaxBytes {
		respCache.mu.Lock()
		respCache.setMarkerLocked(responseCacheStoreKey(key, id), responseCacheLookupKnownOversize, time.Now().Add(cfg.ttl))
		respCache.mu.Unlock()
		return
	}
	markResponseCacheChainOwnerIfOnDemand(key)
	setResponseCache(key, id, append([]json.RawMessage{json.RawMessage(strconv.Itoa(len(items)))}, items...))
}
