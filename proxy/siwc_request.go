package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"net/http"
	"sort"
	"strings"
)

type siwcRequestAdaptation struct {
	CheckpointPrefix               *siwcCheckpointPrefix `json:"checkpoint_prefix,omitempty"`
	RequestedReasoningEffort       string                `json:"requested_reasoning_effort,omitempty"`
	SentReasoningEffort            string                `json:"sent_reasoning_effort,omitempty"`
	agentTools                     *siwcAgentTools
	readableToolResults            bool
	preserveEncrypted              bool
	protectedCalls                 map[string]bool
	expectedEncrypted              []json.RawMessage
	hostedWebSearch                bool
	nativeSearchResponses          bool
	requireNativeSearch            bool
	searchInputChanged             bool
	omitWebSearchForJSON           bool
	configurationPersistent        bool
	sentItems                      int
	RemovedFields                  []string       `json:"removed_fields,omitempty"`
	SystemMessages                 int            `json:"system_messages,omitempty"`
	AdditionalTools                int            `json:"additional_tools,omitempty"`
	ReusedAdditionalTools          int            `json:"reused_additional_tools,omitempty"`
	StableSpecToDev0               bool           `json:"stable_spec_to_dev0,omitempty"`
	StableSpecMode                 string         `json:"stable_spec_mode,omitempty"`
	StableSpecSkipReason           string         `json:"stable_spec_skip_reason,omitempty"`
	ClientKind                     string         `json:"client_kind,omitempty"`
	LeadFixedUserApplied           bool           `json:"lead_fixed_user_applied"`
	LeadFixedUserSkipReason        string         `json:"lead_fixed_user_skip_reason,omitempty"`
	LeadFixedUserChars             int            `json:"lead_fixed_user_chars,omitempty"`
	LeadFixedUserWSMode            string         `json:"lead_fixed_user_ws_mode,omitempty"`
	LeadFixedUserWSFullReplay      bool           `json:"lead_fixed_user_ws_full_replay,omitempty"`
	ToolRolesRepaired              int            `json:"tool_roles_repaired,omitempty"`
	CacheKeyScoped                 bool           `json:"cache_key_scoped,omitempty"`
	OmittedFields                  int            `json:"omitted_fields,omitempty"`
	RemovedTools                   map[string]int `json:"removed_tools,omitempty"`
	EagerTools                     int            `json:"eager_tools,omitempty"`
	ToolSearchHistory              int            `json:"tool_search_history,omitempty"`
	NamespacesRepaired             int            `json:"namespaces_repaired,omitempty"`
	HistoricalTools                int            `json:"historical_tools,omitempty"`
	OpaqueHistoryOmitted           int            `json:"opaque_history_omitted,omitempty"`
	AgentTaskPartsRedelivered      int            `json:"agent_task_parts_redelivered,omitempty"`
	AgentTaskDuplicatesOmitted     int            `json:"agent_task_duplicates_omitted,omitempty"`
	AgentTaskFailure               *swTaskFailure `json:"agent_task_failure,omitempty"`
	AgentTaskOutcome               string         `json:"agent_task_outcome,omitempty"`
	AgentTaskPlaceholders          int            `json:"agent_task_placeholders,omitempty"`
	AgentToolsMatched              int            `json:"agent_tools_matched,omitempty"`
	AgentCipherDeclared            int            `json:"agent_cipher_declared,omitempty"`
	AgentCipherPrefixClass         string         `json:"agent_cipher_prefix_class,omitempty"`
	PastAgentPartsMissing          int            `json:"historical_agent_parts_unavailable,omitempty"`
	AgentTaskPartsReused           int            `json:"agent_task_parts_reused,omitempty"`
	ToolResultPartsRestored        int            `json:"tool_result_parts_restored,omitempty"`
	ToolResultPartsOmitted         int            `json:"tool_result_parts_omitted,omitempty"`
	ToolDescriptionsRepaired       int            `json:"tool_descriptions_repaired,omitempty"`
	ReasoningEffortOriginal        string         `json:"reasoning_effort_original,omitempty"`
	ReasoningEffortEffective       string         `json:"reasoning_effort_effective,omitempty"`
	ReasoningSummariesInitialized  int            `json:"reasoning_summaries_initialized,omitempty"`
	ReasoningContentPromoted       int            `json:"reasoning_content_promoted,omitempty"`
	ToolCallIDsNormalized          int            `json:"tool_call_ids_normalized,omitempty"`
	ChatToolMessagesConverted      int            `json:"chat_tool_messages_converted,omitempty"`
	ChatToolCallsConverted         int            `json:"chat_tool_calls_converted,omitempty"`
	FunctionArgumentsStringified   int            `json:"function_arguments_stringified,omitempty"`
	ChatFunctionEnvelopesConverted int            `json:"chat_function_envelopes_converted,omitempty"`
	MessageToolDeclarationsMoved   int            `json:"message_tool_declarations_moved,omitempty"`
	resumesCompaction              bool           // First inference after a checkpoint in the outgoing history.
	CompactionMode                 string         `json:"compaction_mode,omitempty"`
	CompactionControl              string         `json:"compaction_control,omitempty"`
	WebSearchToolsOmittedForJSON   int            `json:"web_search_tools_omitted_for_json_mode,omitempty"`
	WebSearchToolChoiceAdjusted    bool           `json:"web_search_tool_choice_adjusted,omitempty"`

	siwcSearchRecovery
}

func (d *siwcRequestAdaptation) removedField(key string) {
	if len(d.RemovedFields) >= 32 {
		d.OmittedFields++
		return
	}
	if len(key) > 128 {
		key = strings.ToValidUTF8(key[:128], "") + "…"
	}
	d.RemovedFields = append(d.RemovedFields, key)
}

func siwcInvalid(message string) error {
	return &Error{HTTPStatus: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Code: "siwc_unsupported_capability", Message: message}
}

// Only direct input items request compaction; tool payloads are business data.
func siwcHasCompactionTrigger(input gjson.Result) bool {
	trigger := isDirectCompactionTrigger(input)
	if input.IsArray() {
		input.ForEach(func(_, item gjson.Result) bool {
			trigger = isDirectCompactionTrigger(item)
			return !trigger
		})
	}
	return trigger
}

// prepareSIWCRequest uses RawMessage throughout: tools, images, PDFs and large
// integer arguments must survive HTTP/WS conversion without float64 rounding.
// History expansion is the transport's responsibility, before this function.
func prepareSIWCRequest(body []byte, websocket bool, history ...[]json.RawMessage) ([]byte, siwcRequestAdaptation, error) {
	prepared, diag, err := prepareSIWCRequestRoot(context.Background(), body, websocket, false, history...)
	if err != nil {
		return nil, diag, err
	}
	return prepared.marshal(), diag, nil
}

// Keep the private envelope mutable until account-scoped controls are applied;
// the account adapter can then serialize the large history only once.
func prepareSIWCRequestRoot(ctx context.Context, body []byte, websocket, nativeSearch bool, history ...[]json.RawMessage) (*siwcPreparedRequest, siwcRequestAdaptation, error) {
	root, valid := siwcObjectView(body)
	if !valid {
		return nil, siwcRequestAdaptation{}, siwcInvalid("SIWC 请求必须是 JSON 对象")
	}
	return adaptSIWCRequestItems(ctx, body, root, websocket, nativeSearch, nil, history...)
}

type siwcTurnMetadataKey struct{}

func withSIWCTurnMetadataHeaders(ctx context.Context, headers http.Header) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if headers == nil {
		return ctx
	}
	raw := strings.TrimSpace(headers.Get(codexTurnMetadataHeader))
	if raw == "" || !turnMetadataHasPersistentEffort(gjson.Parse(raw)) {
		return ctx
	}
	return context.WithValue(ctx, siwcTurnMetadataKey{}, true)
}

func siwcPersistentTurnMetadata(ctx context.Context, root map[string]json.RawMessage) bool {
	if ctx != nil {
		if persistent, _ := ctx.Value(siwcTurnMetadataKey{}).(bool); persistent {
			return true
		}
	}
	return turnMetadataHasPersistentEffort(gjson.ParseBytes(root["client_metadata"]).Get("x-codex-turn-metadata"))
}

func updateSIWCRootReasoning(root map[string]json.RawMessage, update func(map[string]json.RawMessage)) error {
	var reasoning map[string]json.RawMessage
	if len(root["reasoning"]) > 0 && string(root["reasoning"]) != "null" {
		if !gjson.ParseBytes(root["reasoning"]).IsObject() || json.Unmarshal(root["reasoning"], &reasoning) != nil {
			return siwcInvalid("SIWC 功能参数必须为对象：reasoning")
		}
	}
	if reasoning == nil {
		reasoning = make(map[string]json.RawMessage)
	}
	update(reasoning)
	root["reasoning"], _ = json.Marshal(reasoning)
	return nil
}

// foldSIWCRootReasoning expands gpt-6.3-astra effort aliases and folds flat
// reasoning_effort into nested reasoning.effort before configuration updates.
func foldSIWCRootReasoning(root map[string]json.RawMessage, model string, diag *siwcRequestAdaptation) (string, error) {
	if base, aliasEffort, ok := parseGPT63AstraEffortAlias(model); ok && aliasEffort != "" {
		model = base
		root["model"], _ = json.Marshal(base)
		if err := updateSIWCRootReasoning(root, func(r map[string]json.RawMessage) {
			r["effort"], _ = json.Marshal(aliasEffort)
		}); err != nil {
			return model, err
		}
	}
	if rawFlat, exists := root["reasoning_effort"]; exists {
		if flat := gjson.ParseBytes(rawFlat); flat.Type == gjson.String {
			if trimmed := strings.ToLower(strings.TrimSpace(flat.Str)); trimmed != "" {
				existing := gjson.GetBytes(root["reasoning"], "effort")
				if !existing.Exists() || existing.Type == gjson.Null || (existing.Type == gjson.String && strings.TrimSpace(existing.Str) == "") {
					if err := updateSIWCRootReasoning(root, func(r map[string]json.RawMessage) {
						r["effort"], _ = json.Marshal(trimmed)
					}); err != nil {
						return model, err
					}
				}
			}
		}
		delete(root, "reasoning_effort")
		diag.removedField("reasoning_effort")
	}
	return model, nil
}

// SW natively supports Codex continuous thinking on the Responses wire as
// reasoning={"effort":"disabled","context":"all_turns"}; "persistent" is the
// local Codex CLI spelling and must be normalized without downgrading effort.
func normalizeSIWCPersistentReasoning(root map[string]json.RawMessage, diag *siwcRequestAdaptation, metaPersistent bool) error {
	effort := strings.ToLower(strings.TrimSpace(gjson.GetBytes(root["reasoning"], "effort").String()))
	switch {
	case effort == "persistent":
		if err := updateSIWCRootReasoning(root, func(r map[string]json.RawMessage) {
			r["effort"] = json.RawMessage(`"disabled"`)
			r["context"] = json.RawMessage(`"all_turns"`)
		}); err != nil {
			return err
		}
		diag.ReasoningEffortOriginal, diag.ReasoningEffortEffective = "persistent", "disabled"
	case effort == "disabled":
		if metaPersistent || diag.configurationPersistent {
			existing := gjson.GetBytes(root["reasoning"], "context")
			if !existing.Exists() || existing.Type != gjson.String || !strings.EqualFold(strings.TrimSpace(existing.Str), "all_turns") {
				if err := updateSIWCRootReasoning(root, func(r map[string]json.RawMessage) {
					r["context"] = json.RawMessage(`"all_turns"`)
				}); err != nil {
					return err
				}
			}
		}
	case effort == "" && metaPersistent:
		if err := updateSIWCRootReasoning(root, func(r map[string]json.RawMessage) {
			r["effort"] = json.RawMessage(`"disabled"`)
			r["context"] = json.RawMessage(`"all_turns"`)
		}); err != nil {
			return err
		}
		diag.ReasoningEffortOriginal, diag.ReasoningEffortEffective = "persistent", "disabled"
	}
	return nil
}

// root belongs to a validated envelope. Keep input as immutable item slices
// until the final HTTP/WS serialization instead of building an intermediate
// full-history array that would immediately be copied into the request again.
func adaptSIWCRequestItems(ctx context.Context, body []byte, root map[string]json.RawMessage, websocket, nativeSearch bool, wire []json.RawMessage, history ...[]json.RawMessage) (*siwcPreparedRequest, siwcRequestAdaptation, error) {
	policy := requestEncryptedInputPolicy(ctx)
	diag := siwcRequestAdaptation{
		nativeSearchResponses:    nativeSearch,
		preserveEncrypted:        policy.enabled,
		readableToolResults:      policy.readableTools,
		RequestedReasoningEffort: siwcReasoningEffortLabel(gjson.GetBytes(root["reasoning"], "effort").String()),
	}
	// Only direct compaction envelopes require normalization. Keep ordinary
	// long histories out of gjson's full-input string copy.
	compaction := wire == nil && siwcRawHasCompactionTrigger(root["input"])
	if compaction {
		body = normalizeCompactionTriggerFinal(body, false)
		var valid bool
		root, valid = siwcObjectView(body)
		if !valid {
			return nil, diag, siwcInvalid("SIWC 请求必须是 JSON 对象")
		}
	}
	var model string
	if json.Unmarshal(root["model"], &model) != nil || strings.TrimSpace(model) == "" {
		return nil, diag, siwcInvalid("SIWC 请求缺少模型")
	}
	foldedModel, foldErr := foldSIWCRootReasoning(root, model, &diag)
	if foldErr != nil {
		return nil, diag, foldErr
	}
	model = foldedModel
	metaPersistent := siwcPersistentTurnMetadata(ctx, root)
	var tier string
	if raw, ok := root["service_tier"]; ok && string(raw) != "null" {
		if json.Unmarshal(raw, &tier) != nil {
			return nil, diag, siwcInvalid("SIWC service_tier 必须为字符串")
		}
		if !validSIWCServiceTier(tier) {
			return nil, diag, siwcInvalid("SIWC 不支持此 service_tier，可选 default、priority、ultrafast、slow")
		}
		if tier == "ultrafast" && isGPT63AstraModel(model) {
			root["service_tier"] = json.RawMessage(`"priority"`)
		}
	}
	input := wire
	if input == nil {
		if raw := root["input"]; len(raw) != 0 && string(raw) != "null" {
			if bytes.TrimSpace(raw)[0] == '[' {
				input = responseArrayView(raw)
			} else {
				var text string
				if json.Unmarshal(raw, &text) != nil {
					return nil, diag, siwcInvalid("SIWC input 必须为字符串或数组")
				}
				item, _ := json.Marshal(map[string]interface{}{"type": "message", "role": "user", "content": []map[string]string{{"type": "input_text", "text": text}}})
				input = []json.RawMessage{item}
			}
		}
	}
	if input == nil {
		input = []json.RawMessage{}
	}
	originalInput := input
	if len(history) > 0 {
		originalInput = history[0]
	}
	// WS ingress and fast forwarding can skip the HTTP Responses translator.
	// Carry the caller's JSON format into the public Responses field on either path.
	switch gjson.GetBytes(root["response_format"], "type").Str {
	case "text", "json_object", "json_schema":
		if err := keepSIWCSearchJSONFormat(root); err != nil {
			return nil, diag, err
		}
	}
	if compaction {
		// Keep the single direct trigger out of tool/history adaptation.
		if len(input) == 0 || !siwcRawHasCompactionTriggerItem(input[len(input)-1]) {
			return nil, diag, siwcInvalid("压缩请求缺少有效的末尾触发项")
		}
		input = input[:len(input)-1]
		if err := adaptSIWCExplicitCompaction(root, &diag); err != nil {
			return nil, diag, err
		}
	}
	if diag.preserveEncrypted {
		diag.expectedEncrypted = encryptedHistoryItems(input)
		diag.protectedCalls = protectedEncryptedCallIDs(diag.expectedEncrypted, history)
	}
	input, err := siwcChatInput(input, &diag, true)
	if err != nil {
		return nil, diag, err
	}
	if len(history) > 0 {
		// Normalize a private copy for delta declaration lookup. Do not alter
		// the original history or the prefix hashes used by connection reuse.
		var full []json.RawMessage
		var convertErr error
		if len(wire) > 0 && len(wire) == len(history[0]) && &wire[0] == &history[0][0] {
			full = append([]json.RawMessage(nil), input...)
		} else {
			full, convertErr = siwcChatInput(history[0], &siwcRequestAdaptation{}, wire != nil)
		}
		if convertErr != nil {
			return nil, diag, convertErr
		}
		history = [][]json.RawMessage{full}
	}
	if choice, exists := root["tool_choice"]; exists {
		root["tool_choice"], err = siwcChatToolChoice(choice, &diag, 0)
		if err != nil {
			return nil, diag, err
		}
	}
	redeliveries := swTaskRedeliveries{frame: "full", compaction: compaction, strictReview: model == "codex-auto-review"}
	if websocket && gjson.ParseBytes(root["previous_response_id"]).Str != "" {
		redeliveries.frame = "ws_delta"
	}
	// Only the executor supplies an already validated, expanded history
	// with the wire items. Keep this proof local, outside the diagnostic.
	validatedHistory := wire != nil
	input, err = adaptSIWCToolsWithHistory(ctx, root, input, history, &diag, &redeliveries, validatedHistory)
	if err != nil {
		if failure := redeliveries.failure; failure != nil {
			diag.AgentTaskFailure = failure
			siwcDiagnosticObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
				if d.SIWC == nil {
					d.SIWC = &siwcContinuationDiagnostic{}
				}
				d.SIWC.Adaptation.AgentTaskFailure = failure
			})
		}
		return nil, diag, err
	}
	input, err = adaptSIWCConfiguration(root, input, history, &diag, validatedHistory)
	if err != nil {
		return nil, diag, err
	}
	if err := normalizeSIWCPersistentReasoning(root, &diag, metaPersistent); err != nil {
		return nil, diag, err
	}
	input, err = adaptSIWCCallIDs(input, history, &diag, validatedHistory)
	if err != nil {
		return nil, diag, err
	}
	for i, raw := range input {
		if diag.keepsEncrypted(raw) {
			if !compaction {
				kind := gjson.Get(borrowedJSONString(raw), "type").Str
				diag.resumesCompaction = kind == "compaction" && gjson.Get(borrowedJSONString(raw), "encrypted_content").Str != ""
			}
			continue
		}
		itemRaw := bytes.TrimSpace(raw)
		if len(itemRaw) == 0 || itemRaw[0] != '{' {
			return nil, diag, siwcInvalid("SIWC input 包含无效条目")
		}
		item, duplicates := responseObjectView(itemRaw)
		content := item["content"]
		if duplicates {
			// Preserve the old validation's first-key precedence on ambiguous
			// envelopes. Ordinary items borrow their content without copying.
			content = json.RawMessage(gjson.GetBytes(raw, "content").Raw)
		}
		roleChanged := false
		if string(item["role"]) == `"system"` {
			item["role"] = json.RawMessage(`"developer"`)
			diag.SystemMessages++
			roleChanged = true
		}
		// Only envelope metadata is private. A tool result/schema containing
		// an identically named field is business data and stays byte-exact.
		kind := sessionContextValue(item["type"]).Str
		if kind == "compaction" {
			diag.resumesCompaction = !compaction && len(item["encrypted_content"]) > 0
		} else if diag.resumesCompaction && (string(item["role"]) == `"assistant"` || (kind != "" && kind != "message" && kind != "additional_tools")) {
			diag.resumesCompaction = false
		}
		changed, err := adaptSIWCReasoningEnvelope(kind, item, &diag)
		if err != nil {
			return nil, diag, err
		}
		var toolOutput []json.RawMessage
		if diag.readableToolResults && siwcToolResultType(kind) {
			var restored, omitted int
			var unavailable bool
			toolOutput, restored, omitted, unavailable = siwcReadableToolParts(item)
			if unavailable {
				return nil, diag, siwcInvalid("加密工具结果没有可读内容，请提供工具输出。")
			}
			if restored+omitted > 0 {
				// The old item ID could hydrate the original encrypted result.
				// Its call_id still pairs the result with the original tool.
				delete(item, "id")
				changed = true
				diag.ToolResultPartsRestored += restored
				diag.ToolResultPartsOmitted += omitted
			}
		}
		for key := range item {
			if siwcPrivateProtocolField(key) || isTurnStateField(key) || isTurnStateContainer(key) {
				delete(item, key)
				changed = true
			}
		}
		if string(item["type"]) == `"additional_tools"` {
			// Both newly generated declarations and older replayed histories
			// must satisfy the public Responses schema. Other input kinds (for
			// example function_call/output) do not acquire a message role.
			role := gjson.ParseBytes(item["role"])
			if role.Type == gjson.Null || role.Type == gjson.String && role.String() == "" {
				item["role"] = json.RawMessage(`"developer"`)
				changed = true
				diag.ToolRolesRepaired++
			}
		}
		if toolOutput != nil {
			input[i] = appendSIWCObjectWithArray(nil, item, "output", toolOutput)
		} else if changed || roleChanged {
			input[i] = marshalResponseObject(item)
		}
		// content belongs to an already validated item. Inspect only media
		// envelope fields without cloning base64 images or large text parts.
		var parts []json.RawMessage
		if len(content) > 0 && content[0] == '[' {
			parts = responseArrayView(content)
		} else if len(content) > 0 && string(content) != "null" {
			// Preserve gjson.Array's singleton behavior for non-array content.
			parts = []json.RawMessage{content}
		}
		partsChanged := false
		for j, part := range parts {
			partKind := siwcInputField(part, "type", !duplicates).String()
			if isAudioContentBlockType(partKind) || isVideoContentBlockType(partKind) {
				if !isGPT63AstraModel(model) {
					return nil, diag, siwcInvalid("音频或视频输入需要 gpt-6.3-astra")
				}
				if duplicates {
					return nil, diag, siwcInvalid("音视频消息含有重复字段")
				}
				updated, partChanged, err := adaptSIWCMediaPart(part, partKind)
				if err != nil {
					return nil, diag, err
				}
				if partChanged {
					parts[j] = updated
					partsChanged = true
				}
			} else if partKind == "input_file" && siwcInputField(part, "file_id", !duplicates).String() != "" {
				return nil, diag, siwcInvalid("SIWC 不支持 Files 上传引用，请使用内联 file_data 或可访问的 file_url")
			}
		}
		if partsChanged {
			if toolOutput != nil {
				item["content"] = marshalResponseArray(parts)
				input[i] = appendSIWCObjectWithArray(nil, item, "output", toolOutput)
			} else {
				input[i] = appendSIWCObjectWithArray(nil, item, "content", parts)
			}
		}
		if isAudioContentBlockType(kind) || isVideoContentBlockType(kind) {
			if !isGPT63AstraModel(model) {
				return nil, diag, siwcInvalid("音频或视频输入需要 gpt-6.3-astra")
			}
			if duplicates {
				return nil, diag, siwcInvalid("音视频消息含有重复字段")
			}
			updated, _, err := adaptSIWCMediaPart(input[i], kind)
			if err != nil {
				return nil, diag, err
			}
			input[i] = updated
		}
	}
	// The SIWC preview rejects flat top-level function/custom declarations.
	// additional_tools retains the default namespace and the original call name,
	// so clients do not need a synthetic tool name/namespace reversal layer.
	var tools []json.RawMessage
	_ = json.Unmarshal(root["tools"], &tools)
	var flat, remaining []json.RawMessage
	for _, tool := range tools {
		kind := gjson.GetBytes(tool, "type").String()
		if kind == "function" || kind == "custom" {
			flat = append(flat, tool)
		} else {
			remaining = append(remaining, tool)
		}
	}
	if len(flat) > 0 {
		declaration, _ := json.Marshal(map[string]interface{}{"type": "additional_tools", "role": "developer", "tools": flat})
		input = append([]json.RawMessage{declaration}, input...)
		if len(remaining) == 0 {
			delete(root, "tools")
		} else {
			root["tools"], _ = json.Marshal(remaining)
		}
		diag.AdditionalTools = len(flat)
	}
	if !maybeApplyLeadFixedUser(ctx, root, &input, compaction, &diag) {
		maybeMoveStableInstructionsToDev0(ctx, root, &input, compaction, &diag, nil)
	}
	for _, key := range []string{"background", "conversation", "max_output_tokens", "max_tool_calls", "metadata", "moderation", "multi_agent", "prompt", "prompt_cache_retention", "safety_identifier", "temperature", "top_logprobs", "top_p", "truncation", "user"} {
		if _, exists := root[key]; exists {
			delete(root, key)
			diag.removedField(key)
		}
	}
	// This model rejects the whole optional cache-control object on SIWC.
	// Keep prompt_cache_key (and all history) so normal prefix caching and
	// session affinity remain available. Other models retain their controls.
	modelID := strings.ToLower(strings.TrimSpace(model))
	if modelID == "gpt-5.6-sol" {
		if _, exists := root["prompt_cache_options"]; exists {
			delete(root, "prompt_cache_options")
			diag.removedField("prompt_cache_options")
		}
	}
	for key := range root {
		if !siwcRequestField(key) {
			delete(root, key)
			diag.removedField(key)
		}
	}
	for key, fields := range map[string][]string{
		"reasoning":            {"effort", "summary", "generate_summary", "mode"},
		"text":                 {"format", "verbosity"},
		"prompt_cache_options": {"mode", "ttl", "prewarm", "comparison_response_id"},
		"access_programs":      {"cyber"},
	} {
		if value, ok := root[key]; ok {
			clean, err := siwcControlObject(value, key, fields, &diag)
			if err != nil {
				return nil, diag, err
			}
			// The upstream's supported effort list for these SIWC models starts
			// at low. Normalize only the unsupported lower levels; never raise
			// a valid effort or change a tool payload with similarly named keys.
			if key == "reasoning" && (modelID == "gpt-6.3-astra" || modelID == "gpt-6-astra" || modelID == "gpt-6.1-sol" || modelID == "gpt-6.2-astra" || modelID == "gpt-6.2-sol") {
				effort := gjson.GetBytes(clean, "effort").String()
				if effort == "none" || effort == "minimal" {
					clean, err = sjson.SetBytes(clean, "effort", "low")
					if err != nil {
						return nil, diag, err
					}
					diag.ReasoningEffortOriginal, diag.ReasoningEffortEffective = effort, "low"
				}
			}
			// This SIWC model rejects the client's ultra level and advertises
			// max as its highest supported level. Keep the mapping model-scoped.
			if key == "reasoning" && modelID == "gpt-5.6-sol" && gjson.GetBytes(clean, "effort").String() == "ultra" {
				clean, err = sjson.SetBytes(clean, "effort", "max")
				if err != nil {
					return nil, diag, err
				}
				diag.ReasoningEffortOriginal, diag.ReasoningEffortEffective = "ultra", "max"
			}
			root[key] = clean
		}
	}
	if compaction {
		input = append(input, json.RawMessage(`{"type":"compaction_trigger"}`))
	}
	diag.resumesCompaction = diag.resumesCompaction && !bytes.Equal(root["generate"], []byte("false"))
	if diag.resumesCompaction {
		if r := siwcHTTPRouteFrom(ctx); r != nil && r.Strict && !r.inheritPrompt {
			if b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); b != nil && b.executor != nil {
				diag.CheckpointPrefix = b.executor.checkpointHints.resume(ctx, originalInput, r.implicitPrompt)
			}
		}
	}
	root["store"] = json.RawMessage("false")
	if websocket {
		root["type"] = json.RawMessage(`"response.create"`)
		delete(root, "stream")
		delete(root, "stream_options")
	} else {
		if previous, exists := root["previous_response_id"]; exists && string(previous) != "null" && string(previous) != `""` {
			return nil, diag, siwcInvalid("SIWC HTTP 续接需要先恢复本地历史")
		}
		delete(root, "previous_response_id")
		delete(root, "type")
		delete(root, "stream_id")
		delete(root, "stream_options")
		root["stream"] = json.RawMessage("true")
	}
	sort.Strings(diag.RemovedFields)
	diag.SentReasoningEffort = siwcReasoningEffortLabel(gjson.GetBytes(root["reasoning"], "effort").String())
	// All values are validated source slices or JSON produced above. Build
	// each container once; encoding/json would rescan and escape the complete
	// history separately for the input array and its parent request.
	redeliveries.remember()
	diag.PastAgentPartsMissing = redeliveries.unavailable
	diag.AgentTaskDuplicatesOmitted = redeliveries.duplicates
	diag.AgentTaskPartsRedelivered, diag.AgentTaskPartsReused = redeliveries.redelivered, redeliveries.reused
	if redeliveries.unexecuted != nil {
		diag.AgentTaskFailure = redeliveries.failure
		return nil, diag, redeliveries.unexecuted
	}
	if redeliveries.unavailable > 0 {
		diag.AgentTaskOutcome = "forwarded_after_omission"
	}
	if redeliveries.placeholders > 0 {
		diag.AgentTaskPlaceholders = redeliveries.placeholders
		diag.AgentTaskOutcome = "forwarded_with_task_placeholder"
	}
	return &siwcPreparedRequest{fields: root, input: input}, diag, nil
}
