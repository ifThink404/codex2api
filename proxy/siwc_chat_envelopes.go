package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Some Responses clients send Chat tool envelopes inside input. Convert only
// protocol envelopes; never traverse arguments, schemas or tool result data.
// Object-valued function arguments are encoded once as the protocol's JSON
// string, without decoding their contents or rounding large JSON numbers.
func siwcChatInput(input []json.RawMessage, diag *siwcRequestAdaptation, validated ...bool) ([]json.RawMessage, error) {
	out := make([]json.RawMessage, 0, len(input))
	for i, raw := range input {
		if diag.keepsEncrypted(raw) {
			out = append(out, raw)
			continue
		}
		// These slices were already validated by the caller. Ordinary large
		// messages/results need no full gjson copy and repeated envelope scans.
		if len(validated) > 0 && validated[0] && len(raw) >= 4<<10 && siwcChatEnvelopeUnchanged(raw) {
			out = append(out, raw)
			continue
		}
		v := gjson.ParseBytes(raw)
		kind, role := v.Get("type").String(), v.Get("role").String()
		if kind == "function_call" {
			if arguments := v.Get("arguments"); arguments.IsObject() {
				encoded, err := json.Marshal(arguments.Raw)
				if err != nil {
					return nil, err
				}
				raw, err = sjson.SetRawBytes(raw, "arguments", encoded)
				if err != nil {
					return nil, err
				}
				diag.FunctionArgumentsStringified++
			}
		}
		if kind != "" && kind != "message" {
			out = append(out, raw)
			continue
		}
		if role != "tool" && !v.Get("tools").Exists() && !(role == "assistant" && v.Get("tool_calls").Exists()) {
			out = append(out, raw)
			continue
		}
		var item map[string]json.RawMessage
		if json.Unmarshal(raw, &item) != nil || item == nil {
			return nil, siwcChatEnvelopeError(fmt.Sprintf("input[%d]", i), "消息必须为对象")
		}
		if role == "tool" {
			id := v.Get("tool_call_id")
			if id.Type != gjson.String || id.String() == "" || !v.Get("content").Exists() || v.Get("content").Type == gjson.Null {
				return nil, siwcChatEnvelopeError(fmt.Sprintf("input[%d]", i), "tool 消息需要 tool_call_id 和原始 content，不能补造调用或结果")
			}
			content := item["content"]
			if v.Get("content").IsArray() {
				var parts []json.RawMessage
				_ = json.Unmarshal(content, &parts)
				for j, part := range parts {
					if gjson.GetBytes(part, "type").String() == "text" {
						var p map[string]json.RawMessage
						_ = json.Unmarshal(part, &p)
						p["type"] = json.RawMessage(`"input_text"`)
						parts[j], _ = json.Marshal(p)
					}
				}
				content, _ = json.Marshal(parts)
			} else if v.Get("content").Type != gjson.String {
				return nil, siwcChatEnvelopeError(fmt.Sprintf("input[%d].content", i), "tool 结果必须为字符串或内容数组")
			}
			converted, _ := json.Marshal(map[string]json.RawMessage{"type": json.RawMessage(`"function_call_output"`), "call_id": item["tool_call_id"], "output": content})
			out = append(out, converted)
			diag.ChatToolMessagesConverted++
			continue
		}
		changed := false
		if tools, exists := item["tools"]; exists {
			// Only explicit control messages can carry declarations. Do not
			// promote arbitrary user/assistant fields into developer controls.
			if role != "developer" && role != "system" {
				return nil, siwcChatEnvelopeError(fmt.Sprintf("input[%d].tools", i), "请把工具声明放在顶层 tools 或 additional_tools 条目")
			}
			if !gjson.ParseBytes(tools).IsArray() {
				return nil, siwcChatEnvelopeError(fmt.Sprintf("input[%d].tools", i), "tools 必须为数组")
			}
			declaration, _ := json.Marshal(map[string]json.RawMessage{"type": json.RawMessage(`"additional_tools"`), "role": json.RawMessage(`"developer"`), "tools": tools})
			out = append(out, declaration)
			delete(item, "tools")
			diag.MessageToolDeclarationsMoved++
			changed = true
		}
		calls, hasCalls := item["tool_calls"]
		if hasCalls && role == "assistant" {
			if !gjson.ParseBytes(calls).IsArray() {
				return nil, siwcChatEnvelopeError(fmt.Sprintf("input[%d].tool_calls", i), "tool_calls 必须为数组")
			}
			delete(item, "tool_calls")
			changed = true
		}
		if changed {
			raw, _ = json.Marshal(item)
		}
		// A Chat assistant message can consist solely of tool_calls. Retain
		// any accompanying text, then emit calls in their original order.
		if !(hasCalls && role == "assistant" && (v.Get("content").Type == gjson.Null || v.Get("content").String() == "" && !v.Get("content").IsArray())) {
			out = append(out, raw)
		}
		if hasCalls && role == "assistant" {
			for j, call := range gjson.ParseBytes(calls).Array() {
				if call.Get("type").String() != "function" || call.Get("id").Type != gjson.String || call.Get("id").String() == "" || call.Get("function.name").String() == "" || call.Get("function.arguments").Type != gjson.String {
					return nil, siwcChatEnvelopeError(fmt.Sprintf("input[%d].tool_calls[%d]", i, j), "函数调用需要原始 id、function.name 和字符串 arguments")
				}
				converted, _ := json.Marshal(map[string]json.RawMessage{"type": json.RawMessage(`"function_call"`), "call_id": json.RawMessage(call.Get("id").Raw), "name": json.RawMessage(call.Get("function.name").Raw), "arguments": json.RawMessage(call.Get("function.arguments").Raw)})
				out = append(out, converted)
				diag.ChatToolCallsConverted++
			}
		}
	}
	return out, nil
}

// Only used on validated JSON. Preserve the old path for duplicate keys and
// envelopes requiring conversion; business payloads are never rewritten here.
func siwcChatEnvelopeUnchanged(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return false
	}
	item, duplicates := responseObjectView(raw)
	if duplicates {
		return false
	}
	kind := siwcEnvelopeValue(item, "type").String()
	if kind == "function_call" {
		arguments := bytes.TrimSpace(item["arguments"])
		return len(arguments) == 0 || arguments[0] != '{'
	}
	if kind != "" && kind != "message" {
		return true
	}
	role := siwcEnvelopeValue(item, "role").String()
	_, tools := item["tools"]
	_, calls := item["tool_calls"]
	return role != "tool" && !tools && !(role == "assistant" && calls)
}

func siwcChatFunction(tool map[string]json.RawMessage, path string, diag *siwcRequestAdaptation) (bool, error) {
	kind := gjson.ParseBytes(tool["type"]).String()
	raw, exists := tool["function"]
	if !exists || (kind != "" && kind != "function") {
		return false, nil
	}
	var fn map[string]json.RawMessage
	if json.Unmarshal(raw, &fn) != nil || fn == nil || gjson.ParseBytes(fn["name"]).String() == "" {
		return false, siwcChatEnvelopeError(path, "function 必须包含有效的 name")
	}
	for key, value := range fn {
		if prior, exists := tool[key]; exists && string(prior) != string(value) {
			return false, siwcChatEnvelopeError(path, "嵌套 function 与顶层字段冲突，不能猜测工具定义")
		}
		tool[key] = value
	}
	delete(tool, "function")
	tool["type"] = json.RawMessage(`"function"`)
	diag.ChatFunctionEnvelopesConverted++
	return true, nil
}

func siwcChatToolChoice(raw json.RawMessage, diag *siwcRequestAdaptation, depth int) (json.RawMessage, error) {
	if depth > 16 {
		return nil, siwcChatEnvelopeError("tool_choice", "工具选择嵌套过深")
	}
	value := gjson.ParseBytes(raw)
	if !value.IsObject() {
		if diag.nativeSearchResponses && value.Type == gjson.String && isHostedWebSearchType(value.Str) {
			return json.RawMessage(`{"type":"web_search"}`), nil
		}
		return raw, nil
	}
	var choice map[string]json.RawMessage
	_ = json.Unmarshal(raw, &choice)
	changed, err := siwcChatFunction(choice, "tool_choice", diag)
	if err != nil {
		return nil, err
	}
	kind := gjson.ParseBytes(choice["type"]).String()
	if diag.nativeSearchResponses && kind != "web_search" && isHostedWebSearchType(kind) {
		choice["type"] = json.RawMessage(`"web_search"`)
		changed = true
	}
	if kind == "allowed_tools" {
		var tools []json.RawMessage
		if json.Unmarshal(choice["tools"], &tools) == nil {
			for i, tool := range tools {
				tools[i], err = siwcChatToolChoice(tool, diag, depth+1)
				if err != nil {
					return nil, err
				}
			}
			choice["tools"], _ = json.Marshal(tools)
			changed = true
		}
	}
	if changed {
		return json.Marshal(choice)
	}
	return raw, nil
}

// A missing declaration is not a formatting problem. Surface the mismatch
// locally instead of inventing a tool or weakening a forced choice to auto.
func validateSIWCDeclaredToolChoice(raw json.RawMessage, catalog siwcToolCatalog, depth int) error {
	if depth > 16 {
		return siwcChatEnvelopeError("tool_choice", "工具选择嵌套过深")
	}
	v := gjson.ParseBytes(raw)
	if v.Type == gjson.String && (v.String() == "function" || v.String() == "custom") {
		return siwcChatEnvelopeError("tool_choice", "指定函数或自定义工具需要包含 type 和 name 的对象，并提供对应工具声明")
	}
	kind := v.Get("type").String()
	if kind == "allowed_tools" {
		for _, choice := range v.Get("tools").Array() {
			if err := validateSIWCDeclaredToolChoice(json.RawMessage(choice.Raw), catalog, depth+1); err != nil {
				return err
			}
		}
	}
	if kind != "function" && kind != "custom" {
		return nil
	}
	name := v.Get("name").String()
	candidates := catalog[siwcToolIdentity{kind: kind, name: name}]
	if name == "" || len(candidates) == 0 || (v.Get("namespace").String() != "" && !candidates[v.Get("namespace").String()]) {
		return siwcChatEnvelopeError("tool_choice", "指定的工具没有对应声明，请核对 tools 中的 type、name 和 namespace")
	}
	return nil
}

// These errors contain only public request field paths and validation text.
// Do not classify them as private SIWC credential/admission failures.
func siwcChatEnvelopeError(path, message string) error {
	return ErrBadRequest(path + ": " + message)
}
