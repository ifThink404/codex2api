package proxy

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Hosted Responses tools are distinct from client function/custom tools. In
// particular, a local function named tool_search, exec or spawn_agent is valid.
func siwcUnsupportedTool(kind string) bool {
	switch kind {
	case "image_generation", "file_search", "code_interpreter", "computer", "computer_use_preview", "mcp", "tool_search", "programmatic_tool_calling", "local_shell", "shell", "apply_patch":
		return true
	}
	return false
}

func siwcToolError(path, message string) error {
	return siwcInvalid(path + ": " + message)
}

func filterSIWCTools(raw json.RawMessage, path string, depth int, diag *siwcRequestAdaptation, scope ...string) ([]json.RawMessage, bool, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, false, nil
	}
	if depth > 16 {
		return nil, false, siwcToolError(path, "工具命名空间嵌套过深")
	}
	var tools []json.RawMessage
	if json.Unmarshal(raw, &tools) != nil {
		return nil, false, siwcToolError(path, "tools 必须为数组")
	}
	out := make([]json.RawMessage, 0, len(tools))
	changed := false
	for i, raw := range tools {
		var tool map[string]json.RawMessage
		if json.Unmarshal(raw, &tool) != nil || tool == nil {
			return nil, false, siwcToolError(fmt.Sprintf("%s[%d]", path, i), "工具声明必须为对象")
		}
		modified, err := siwcChatFunction(tool, fmt.Sprintf("%s[%d]", path, i), diag)
		if err != nil {
			return nil, false, err
		}
		kind := gjson.ParseBytes(tool["type"]).String()
		if isHostedWebSearchType(kind) {
			if diag.omitWebSearchForJSON {
				diag.WebSearchToolsOmittedForJSON++
				changed = true
				continue
			}
			diag.hostedWebSearch = true
			if diag.nativeSearchResponses && kind != "web_search" {
				tool["type"] = json.RawMessage(`"web_search"`)
				modified = true
			}
		}
		if siwcUnsupportedTool(kind) {
			if diag.RemovedTools == nil {
				diag.RemovedTools = make(map[string]int)
			}
			diag.RemovedTools[kind]++
			changed = true
			continue
		}
		if kind == "namespace" {
			namespace := gjson.ParseBytes(tool["name"]).String()
			// The public schema requires a namespace description, while Codex
			// clients can omit it. Empty text conveys no invented instructions.
			if gjson.ParseBytes(tool["description"]).Type == gjson.Null {
				tool["description"] = json.RawMessage(`""`)
				diag.ToolDescriptionsRepaired++
				modified = true
			}
			nested, dirty, err := filterSIWCTools(tool["tools"], fmt.Sprintf("%s[%d].tools", path, i), depth+1, diag, namespace)
			if err != nil {
				return nil, false, err
			}
			if len(nested) == 0 {
				changed = true
				continue
			}
			if dirty {
				tool["tools"], _ = json.Marshal(nested)
				modified = true
			}
			if diag.agentTools != nil && namespace == "collaboration" {
				tool["name"], _ = json.Marshal(diag.agentTools.alias)
				modified = true
			}
		}
		if kind == "function" && diag.agentTools != nil {
			name := gjson.ParseBytes(tool["name"]).String()
			local := name
			qualified := false
			if len(scope) == 0 {
				local, qualified = siwcCollaborationLocalName(name)
			}
			inNamespace := len(scope) > 0 && scope[0] == "collaboration"
			if qualified || inNamespace {
				if qualified {
					tool["name"], _ = json.Marshal(diag.agentTools.alias + "." + local)
					modified = true
				}
				if diag.agentTools.names[local] {
					var err error
					tool["parameters"], err = sjson.DeleteBytes(tool["parameters"], "properties.message.encrypted")
					if err != nil {
						return nil, false, err
					}
					modified = true
				}
			}
		}
		if kind == "function" || kind == "custom" || kind == "namespace" {
			if _, exists := tool["defer_loading"]; exists {
				delete(tool, "defer_loading")
				diag.EagerTools++
				modified = true
			}
		}
		if modified {
			raw, _ = json.Marshal(tool)
			changed = true
		}
		out = append(out, raw)
	}
	return out, changed, nil
}

type siwcToolIdentity struct{ kind, name string }
type siwcToolCatalog map[siwcToolIdentity]map[string]bool

func (c siwcToolCatalog) collect(raw json.RawMessage, namespace string, depth int, search *siwcSearchToolSet) {
	if depth > 16 {
		return
	}
	for _, tool := range gjson.ParseBytes(raw).Array() {
		kind := tool.Get("type").String()
		if nested := tool.Get("function"); nested.IsObject() && (kind == "" || kind == "function") {
			// Lookup must see the same identity as envelope normalization,
			// including declarations present only in the prior full history.
			name := nested.Get("name").String()
			if name != "" {
				if search != nil {
					search.other = true
				}
				key := siwcToolIdentity{kind: "function", name: name}
				if c[key] == nil {
					c[key] = make(map[string]bool)
				}
				c[key][namespace] = true
			}
			continue
		}
		if search != nil && kind != "namespace" && !siwcUnsupportedTool(kind) {
			if isHostedWebSearchType(kind) {
				search.hosted = true
			} else {
				search.other = true
			}
		}
		switch kind {
		case "namespace":
			c.collect(json.RawMessage(tool.Get("tools").Raw), tool.Get("name").String(), depth+1, search)
		case "function", "custom":
			name := tool.Get("name").String()
			if name == "" {
				continue
			}
			key := siwcToolIdentity{kind: kind, name: name}
			if c[key] == nil {
				c[key] = make(map[string]bool)
			}
			c[key][namespace] = true
		}
	}
}

// Only completed search/output pairs are removable bookkeeping. Never discard
// a pending call. Server searches have null call IDs, so match those in order.
func siwcCompletedToolSearches(input []json.RawMessage, validated bool) map[int]bool {
	pending := make(map[string][]int)
	completed := make(map[int]bool)
	for i, raw := range input {
		kind := siwcInputField(raw, "type", validated).String()
		if kind != "tool_search_call" && kind != "tool_search_output" {
			continue
		}
		item := gjson.ParseBytes(raw)
		key := item.Get("call_id").String()
		switch kind {
		case "tool_search_call":
			pending[key] = append(pending[key], i)
		case "tool_search_output":
			queue := pending[key]
			if len(queue) == 0 {
				continue
			}
			pending[key] = queue[1:]
			status := item.Get("status").String()
			callStatus := gjson.GetBytes(input[queue[0]], "status").String()
			if item.Get("tools").IsArray() && (status == "" || status == "completed") && (callStatus == "" || callStatus == "completed") {
				completed[queue[0]] = true
			}
		}
	}
	return completed
}

func validateSIWCToolChoice(raw json.RawMessage, hasTools bool, depth int) error {
	if depth > 16 {
		return siwcToolError("tool_choice", "工具选择嵌套过深")
	}
	choice := gjson.ParseBytes(raw)
	if choice.Type == gjson.String {
		if choice.String() == "required" && !hasTools {
			return siwcToolError("tool_choice", "此路径没有可用工具，不能强制调用工具")
		}
		return nil
	}
	if siwcUnsupportedTool(choice.Get("type").String()) {
		return siwcToolError("tool_choice", "此路径不支持指定的托管工具，请改用客户端 function/custom 工具")
	}
	if choice.Get("type").String() == "allowed_tools" {
		for _, tool := range choice.Get("tools").Array() {
			if err := validateSIWCToolChoice(json.RawMessage(tool.Raw), hasTools, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// history, when supplied, is the original full input and input is its suffix.
// Look up declarations there even for a WS delta. Keep the original history and
// prefix hashes unchanged: adaptation changes only the bytes sent upstream.
func adaptSIWCTools(ctx context.Context, root map[string]json.RawMessage, input []json.RawMessage, history [][]json.RawMessage, diag *siwcRequestAdaptation, redeliveries *swTaskRedeliveries) ([]json.RawMessage, error) {
	return adaptSIWCToolsWithHistory(ctx, root, input, history, diag, redeliveries, false)
}

func adaptSIWCToolsWithHistory(ctx context.Context, root map[string]json.RawMessage, input []json.RawMessage, history [][]json.RawMessage, diag *siwcRequestAdaptation, redeliveries *swTaskRedeliveries, validatedHistory bool) ([]json.RawMessage, error) {
	full, offset := input, 0
	fullValidated := true
	if len(history) > 0 && len(history[0]) >= len(input) {
		full, offset = history[0], len(history[0])-len(input)
		fullValidated = validatedHistory
	}
	catalog := make(siwcToolCatalog)
	var available siwcSearchToolSet
	var search *siwcSearchToolSet
	if diag.nativeSearchResponses {
		search = &available
	}
	catalog.collect(root["tools"], "", 0, search)
	agentNames := make(map[string]bool)
	collectSIWCAgentMessageTools(root["tools"], "", agentNames, 0)
	var opaqueAgents []int
	for at, raw := range full {
		switch siwcInputField(raw, "type", fullValidated).String() {
		case "agent_message":
			if at >= offset && swHasForeignAgentPart(input[at-offset]) {
				opaqueAgents = append(opaqueAgents, at-offset)
			} else if at >= offset && offset == 0 {
				redeliveries.collectReadable(ctx, raw)
			}
		case "additional_tools", "tool_search_output":
			declarations := json.RawMessage(gjson.GetBytes(raw, "tools").Raw)
			catalog.collect(declarations, "", 0, search)
			collectSIWCAgentMessageTools(declarations, "", agentNames, 0)
		}
	}
	for _, matched := range agentNames {
		if matched {
			diag.AgentToolsMatched++
		}
	}
	diag.agentTools = newSIWCAgentTools(agentNames, catalog, siwcDiagnosticObserver(ctx))
	completed := siwcCompletedToolSearches(full, fullValidated)
	diag.omitWebSearchForJSON = siwcUsesJSONObject(root)
	var searchEnabled bool
	if diag.nativeSearchResponses {
		searchEnabled, diag.requireNativeSearch = available.selection(root["tool_choice"])
		diag.omitWebSearchForJSON = diag.omitWebSearchForJSON && !searchEnabled
		if searchEnabled && len(root["response_format"]) != 0 {
			if err := keepSIWCSearchJSONFormat(root); err != nil {
				return nil, err
			}
		}
	}
	tools, changed, err := filterSIWCTools(root["tools"], "tools", 0, diag)
	if err != nil {
		return nil, err
	}
	if changed {
		if len(tools) == 0 {
			delete(root, "tools")
		} else {
			root["tools"], _ = json.Marshal(tools)
		}
	}
	hasTools := len(tools) > 0 || len(catalog) > 0 || searchEnabled
	out := make([]json.RawMessage, 0, len(input))
	expected := diag.expectedEncrypted
	var wireEncrypted []json.RawMessage
	checked := 0
	redeliveries.items, redeliveries.offset = input, offset
	// Only a live continuation can use an already delivered prefix. Full
	// HTTP replay (including cache expansion) is indexed directly from input.
	if redeliveries.frame == "ws_delta" && offset > 0 {
		redeliveries.prefix = full[:offset]
	}
	prepared, err := redeliveries.prepare(ctx, diag, opaqueAgents)
	if err != nil {
		return nil, err
	}
	for i, raw := range input {
		if diag.keepsEncrypted(raw) {
			if checked >= len(expected) || !sameHistoryItem(expected[checked], raw) {
				return nil, encryptedHistoryChanged()
			}
			checked++
			if redeliveries.consumed[offset+i] {
				continue
			}
			// Authorize just these SW protocol adaptations before the final
			// wire check. Native ciphertext and other protected fields stay intact.
			switch siwcInputField(raw, "type", true).Str {
			case "agent_message":
				if converted, ok := prepared[i]; ok {
					raw = converted
				} else {
					raw, err = swAgentMessageForReplay(raw, diag, offset+i, redeliveries)
				}
			case "function_call":
				raw, _, err = diag.agentTools.call(raw, true)
			}
			if err != nil {
				return nil, err
			}
			if raw == nil {
				continue
			}
			if protectedEncryptedItem(raw) {
				wireEncrypted = append(wireEncrypted, raw)
			}
			out = append(out, raw)
			continue
		}
		if redeliveries.consumed[offset+i] {
			continue
		}
		kind := siwcInputField(raw, "type", true).String()
		path := fmt.Sprintf("input[%d]", i)
		switch kind {
		case "tool_search_call":
			if !completed[offset+i] {
				return nil, siwcToolError(path, "尚未完成的 tool_search 无法在此路径执行，请先在客户端加载工具声明")
			}
			diag.ToolSearchHistory++
			continue
		case "tool_search_output", "additional_tools":
			value := gjson.ParseBytes(raw)
			var item map[string]json.RawMessage
			_ = json.Unmarshal(raw, &item)
			if kind == "tool_search_output" && (!value.Get("tools").IsArray() || (value.Get("status").String() != "" && value.Get("status").String() != "completed")) {
				return nil, siwcToolError(path, "工具搜索结果缺少已加载的 tools，不能丢弃此历史")
			}
			filtered, dirty, err := filterSIWCTools(item["tools"], path+".tools", 0, diag)
			if err != nil {
				return nil, err
			}
			hasTools = hasTools || len(filtered) > 0
			if kind == "tool_search_output" {
				// Preserve the location at which these definitions became visible.
				item = map[string]json.RawMessage{"type": json.RawMessage(`"additional_tools"`), "role": json.RawMessage(`"developer"`)}
				diag.ToolSearchHistory++
				dirty = true
			}
			if dirty {
				if len(filtered) == 0 {
					continue
				}
				item["tools"], _ = json.Marshal(filtered)
				raw, _ = json.Marshal(item)
			}
		case "function_call", "custom_tool_call":
			value := gjson.ParseBytes(raw)
			namespace := value.Get("namespace")
			if namespace.Type == gjson.Null || namespace.Type == gjson.String && namespace.String() == "" {
				toolKind := "function"
				if kind == "custom_tool_call" {
					toolKind = "custom"
				}
				candidates := catalog[siwcToolIdentity{kind: toolKind, name: value.Get("name").String()}]
				if len(candidates) > 1 {
					// Preserve the client's default-namespace semantics when the
					// declarations do not prove a unique binding.
					out = append(out, raw)
					continue
				}
				for candidate := range candidates {
					if candidate != "" {
						var item map[string]json.RawMessage
						_ = json.Unmarshal(raw, &item)
						item["namespace"], _ = json.Marshal(candidate)
						raw, _ = json.Marshal(item)
						diag.NamespacesRepaired++
					}
				}
			}
			if diag.agentTools != nil {
				var err error
				raw, _, err = diag.agentTools.call(raw, true)
				if err != nil {
					return nil, err
				}
			}
		case "agent_message":
			message, ok := prepared[i]
			if !ok {
				message, err = swAgentMessageForReplay(raw, diag, offset+i, redeliveries)
			}
			if err != nil {
				return nil, err
			}
			diag.HistoricalTools++
			if message == nil {
				continue
			}
			raw = message
		case "multi_agent_call", "multi_agent_call_output", "image_generation_call", "file_search_call", "code_interpreter_call", "computer_call", "computer_call_output", "mcp_call", "mcp_list_tools", "mcp_approval_request", "mcp_approval_response", "local_shell_call", "local_shell_call_output", "shell_call", "shell_call_output", "apply_patch_call", "apply_patch_call_output":
			// Keep the old tool record in assistant history, separate from new user tasks.
			diag.HistoricalTools++
			raw = siwcHistoricalTool(raw)
		}
		out = append(out, raw)
	}
	if checked != len(expected) {
		return nil, encryptedHistoryChanged()
	}
	diag.expectedEncrypted = wireEncrypted
	if diag.omitWebSearchForJSON {
		if err := adaptSIWCWebSearchFormat(root, hasTools, diag); err != nil {
			return nil, err
		}
	}
	if err := validateSIWCToolChoice(root["tool_choice"], hasTools, 0); err != nil {
		return nil, err
	}
	if err := validateSIWCDeclaredToolChoice(root["tool_choice"], catalog, 0); err != nil {
		return nil, err
	}
	if diag.agentTools != nil && len(root["tool_choice"]) > 0 {
		root["tool_choice"] = diag.agentTools.choice(root["tool_choice"])
	}
	if diag.nativeSearchResponses {
		// A WS delta may refer to declarations present only in its verified prefix.
		diag.hostedWebSearch = searchEnabled
	}
	return out, nil
}

func siwcHistoricalTool(raw json.RawMessage) json.RawMessage {
	// Strip protocol identity before wrapping a native record as text; otherwise
	// those fields would bypass the normal envelope privacy filter as content.
	var envelope map[string]json.RawMessage
	_ = json.Unmarshal(raw, &envelope)
	changed := false
	for key := range envelope {
		if siwcPrivateProtocolField(key) || isTurnStateField(key) || isTurnStateContainer(key) {
			delete(envelope, key)
			changed = true
		}
	}
	if changed {
		raw, _ = json.Marshal(envelope)
	}
	out, _ := json.Marshal(map[string]any{"type": "message", "role": "assistant", "content": []map[string]string{{"type": "output_text", "text": string(raw)}}})
	return out
}
