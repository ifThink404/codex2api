package proxy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// This is a portable text envelope, not encryption or an authorization token.
// Codex v2 labels message arguments as encrypted_content on the next request.
// Decode only our envelope and retain user-level message semantics.
const siwcAgentTextPrefix = "c2a-msg-v1:"

type siwcAgentTools struct {
	alias string
	names map[string]bool
}

func siwcAgentMessageFunction(name string) bool {
	return name == "spawn_agent" || name == "send_message" || name == "followup_task"
}

func collectSIWCEncryptedAgentTools(raw json.RawMessage, namespace string, names map[string]bool, depth int) {
	if depth > 16 {
		return
	}
	gjson.ParseBytes(raw).ForEach(func(_, tool gjson.Result) bool {
		kind := tool.Get("type").String()
		if nested := tool.Get("function"); nested.IsObject() && (kind == "" || kind == "function") {
			tool, kind = nested, "function"
		}
		name := tool.Get("name").String()
		if kind == "namespace" {
			collectSIWCEncryptedAgentTools(json.RawMessage(tool.Get("tools").Raw), name, names, depth+1)
		} else if kind == "function" {
			local := name
			if namespace == "" {
				local = strings.TrimPrefix(name, "collaboration.")
			}
			if (namespace == "collaboration" || local != name) && siwcAgentMessageFunction(local) && tool.Get("parameters.properties.message.encrypted").Bool() {
				names[local] = true
			}
		}
		return true
	})
}

func newSIWCAgentTools(names map[string]bool, catalog siwcToolCatalog) *siwcAgentTools {
	if len(names) == 0 {
		return nil
	}
	for suffix := 0; ; suffix++ {
		alias := "c2a_collaboration"
		if suffix > 0 {
			alias += fmt.Sprint("_", suffix)
		}
		occupied := false
		for identity, namespaces := range catalog {
			if namespaces[alias] || strings.HasPrefix(identity.name, alias+".") {
				occupied = true
				break
			}
		}
		if !occupied {
			return &siwcAgentTools{alias: alias, names: names}
		}
	}
}

func decodeSIWCAgentText(token string) (string, bool) {
	if !strings.HasPrefix(token, siwcAgentTextPrefix) {
		return "", false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(token, siwcAgentTextPrefix))
	return string(raw), err == nil && utf8.Valid(raw)
}

func (a *siwcAgentTools) arguments(raw string, encode bool) (string, error) {
	message := gjson.Get(raw, "message")
	if message.Type != gjson.String {
		return raw, nil
	}
	text := message.String()
	if strings.HasPrefix(text, siwcAgentTextPrefix) {
		decoded, ok := decodeSIWCAgentText(text)
		if !ok {
			return "", siwcInvalid("子智能体任务消息封装无效，请重新发送任务。")
		}
		if encode {
			return raw, nil
		}
		text = decoded
	} else if encode {
		text = siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte(text))
	} else {
		return raw, nil
	}
	return sjson.Set(raw, "message", text)
}

func siwcDeclaredMessageCipher(item gjson.Result) bool {
	for _, field := range item.Get("encrypted_function_args").Array() {
		if field.Type == gjson.String && field.Str == "message" {
			return true
		}
	}
	return false
}

// Split only a complete Codex routing header addressed to this recipient.
func swAgentPayload(text, author, recipient string) (header, payload string, ok bool) {
	if author == "" || recipient == "" || strings.ContainsAny(author+recipient, "\r\n") {
		return "", "", false
	}
	kind, tail, ok := strings.Cut(text, "\n")
	if !ok || (kind != "Message Type: NEW_TASK" && kind != "Message Type: MESSAGE") {
		return "", "", false
	}
	routing := "Task name: " + recipient + "\nSender: " + author + "\nPayload:\n"
	payload, ok = strings.CutPrefix(tail, routing)
	return kind + "\n" + routing, payload, ok
}

func swAgentReadableText(item gjson.Result, text string) string {
	if !strings.Contains(text, siwcAgentTextPrefix) {
		return text
	}
	header, token, ok := swAgentPayload(text, item.Get("author").Str, item.Get("recipient").Str)
	if ok && !strings.ContainsAny(token, "\r\n") {
		if original, valid := decodeSIWCAgentText(token); valid && original != "" {
			return header + original
		}
	}
	return text
}

// A client may append the readable copy while resending an old handoff.
// Only the same protocol identity can replace it, never an unrelated next turn.
func swAgentRedelivered(old, next json.RawMessage) bool {
	replacement := gjson.Parse(borrowedJSONString(next))
	if replacement.Get("type").Str != "agent_message" || replacement.Get("encrypted_content").Exists() {
		return false
	}
	prior := gjson.Parse(borrowedJSONString(old))
	if prior.Get("type").Str != "agent_message" {
		return false
	}
	for _, field := range []string{"id", "author", "recipient"} {
		value := prior.Get(field)
		if value.Type != gjson.String || value.Str == "" || value.Str != replacement.Get(field).Str {
			return false
		}
	}
	if prior.Get("encrypted_content").Exists() {
		return false
	}
	content := replacement.Get("content")
	if !content.IsArray() {
		return false
	}
	parts := content.Array()
	if len(parts) != 1 || parts[0].Get("type").Str != "input_text" {
		return false
	}
	header, payload, ok := swAgentPayload(parts[0].Get("text").Str, prior.Get("author").Str, prior.Get("recipient").Str)
	if !ok || strings.TrimSpace(payload) == "" {
		return false
	}
	content = prior.Get("content")
	if !content.IsArray() {
		return false
	}
	parts = content.Array()
	if len(parts) == 2 && parts[0].Get("type").Str == "input_text" && parts[0].Get("text").Str == header {
		parts = parts[1:]
	}
	if len(parts) != 1 || parts[0].Get("type").Str != "encrypted_content" {
		return false
	}
	cipher := parts[0].Get("encrypted_content").Str
	if cipher == "" || strings.HasPrefix(cipher, siwcAgentTextPrefix) {
		return false
	}
	if strings.HasPrefix(payload, siwcAgentTextPrefix) {
		original, valid := decodeSIWCAgentText(payload)
		return valid && strings.TrimSpace(original) != "" && !strings.ContainsAny(payload, "\r\n")
	}
	return true
}

func swAgentMessageForReplay(raw json.RawMessage, diag *siwcRequestAdaptation, index int, historical bool) (json.RawMessage, error) {
	item := gjson.Parse(borrowedJSONString(raw))
	var parts []string
	local, opaque, unsupported := false, false, false
	decode := func(token string) error {
		if !strings.HasPrefix(token, siwcAgentTextPrefix) {
			opaque = true
			return nil
		}
		text, ok := decodeSIWCAgentText(token)
		if !ok || text == "" {
			return siwcInvalid("子智能体任务消息封装无效，请重新发送任务。")
		}
		local = true
		parts = append(parts, text)
		return nil
	}
	if top := item.Get("encrypted_content"); top.Type == gjson.String && top.Str != "" {
		if err := decode(top.Str); err != nil {
			return nil, err
		}
	}
	for _, part := range item.Get("content").Array() {
		switch part.Get("type").Str {
		case "encrypted_content":
			if err := decode(part.Get("encrypted_content").Str); err != nil {
				return nil, err
			}
		case "input_text", "output_text":
			text := part.Get("text")
			if text.Type != gjson.String {
				unsupported = true
			} else {
				parts = append(parts, swAgentReadableText(item, text.Str))
			}
		default:
			unsupported = true
		}
	}
	if opaque && diag.preserveEncrypted {
		if historical && !local {
			return raw, nil
		}
		return nil, siwcToolError(fmt.Sprintf("input[%d]", index), "agent_message 的任务正文无法还原，请由父任务用原始任务文本替换此项后重新投递。")
	}
	if local && diag.preserveEncrypted && unsupported {
		return nil, siwcInvalid("子智能体消息混合了本地任务封装与 SW 无法无损转成文本的内容，请分别发送。")
	}
	if opaque {
		diag.OpaqueHistoryOmitted++
	}
	if len(parts) == 0 {
		return nil, nil
	}
	content := make([]json.RawMessage, len(parts))
	for i, part := range parts {
		content[i] = siwcToolTextPart(part)
	}
	message, err := json.Marshal(map[string]any{"type": "message", "role": "user", "content": content})
	return message, err
}

func (a *siwcAgentTools) call(raw []byte, outbound bool) ([]byte, string, error) {
	return a.rewriteCall(raw, outbound, siwcDeclaredMessageCipher(gjson.ParseBytes(raw)))
}

func (a *siwcAgentTools) rewriteCall(raw []byte, outbound, declaredCipher bool) ([]byte, string, error) {
	if a == nil || gjson.GetBytes(raw, "type").String() != "function_call" {
		return raw, "", nil
	}
	from, to := "collaboration", a.alias
	if !outbound {
		from, to = to, from
	}
	namespace, name := gjson.GetBytes(raw, "namespace").String(), gjson.GetBytes(raw, "name").String()
	var err error
	if namespace != from && (namespace != "" || !strings.HasPrefix(name, from+".")) {
		return raw, "", nil
	}
	localName := name
	if namespace == "" {
		localName = strings.TrimPrefix(name, from+".")
	}
	if !a.names[localName] {
		return raw, "", nil
	}
	if namespace == from {
		raw, err = sjson.SetBytes(raw, "namespace", to)
	} else {
		raw, err = sjson.SetBytes(raw, "name", to+"."+localName)
	}
	if err != nil {
		return raw, "", err
	}
	arguments := gjson.GetBytes(raw, "arguments")
	if arguments.Type == gjson.String && arguments.String() != "" && (outbound || !declaredCipher) {
		converted, failure := a.arguments(arguments.String(), !outbound)
		if failure != nil {
			return nil, "", failure
		}
		if converted != arguments.Str {
			raw, err = sjson.SetBytes(raw, "arguments", converted)
		}
	}
	return raw, localName, err
}

func (a *siwcAgentTools) choice(raw json.RawMessage) json.RawMessage {
	if a == nil || !gjson.ParseBytes(raw).IsObject() {
		return raw
	}
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil {
		return raw
	}
	if gjson.ParseBytes(value["namespace"]).String() == "collaboration" {
		value["namespace"], _ = json.Marshal(a.alias)
	}
	name := gjson.ParseBytes(value["name"]).String()
	if name == "collaboration" && gjson.ParseBytes(value["type"]).String() == "namespace" {
		value["name"], _ = json.Marshal(a.alias)
	} else if gjson.ParseBytes(value["namespace"]).String() == "" && strings.HasPrefix(name, "collaboration.") {
		value["name"], _ = json.Marshal(a.alias + strings.TrimPrefix(name, "collaboration"))
	}
	if tools := value["tools"]; len(tools) > 0 {
		var items []json.RawMessage
		if json.Unmarshal(tools, &items) == nil {
			for i := range items {
				items[i] = a.choice(items[i])
			}
			value["tools"], _ = json.Marshal(items)
		}
	}
	converted, _ := json.Marshal(value)
	return converted
}

type siwcAgentArguments struct {
	buffer                            []byte
	depth                             int
	quoted, escaped, started, emitted bool
	declaredCipher                    bool
}

func (a *siwcAgentArguments) append(delta string) bool {
	a.buffer = append(a.buffer, delta...)
	for _, ch := range []byte(delta) {
		if a.quoted {
			if a.escaped {
				a.escaped = false
			} else if ch == '\\' {
				a.escaped = true
			} else if ch == '"' {
				a.quoted = false
			}
			continue
		}
		switch ch {
		case '"':
			a.quoted = true
		case '{', '[':
			a.depth++
			a.started = true
		case '}', ']':
			a.depth--
		}
	}
	return a.started && a.depth == 0 && !a.quoted
}

type siwcAgentProjection struct {
	tools     *siwcAgentTools
	arguments map[string]*siwcAgentArguments
}

func (p *siwcAgentProjection) projectItem(item gjson.Result) ([]byte, string, error) {
	declared := siwcDeclaredMessageCipher(item)
	if state := p.arguments[item.Get("id").Str]; state != nil {
		declared = declared || state.declaredCipher
	}
	return p.tools.rewriteCall([]byte(item.Raw), false, declared)
}

func newSIWCAgentProjection(tools *siwcAgentTools) *siwcAgentProjection {
	if tools == nil {
		return nil
	}
	return &siwcAgentProjection{tools: tools, arguments: make(map[string]*siwcAgentArguments)}
}

// Buffer only arguments of the three delivery tools. Emit the complete encoded
// argument string on the final upstream delta, retaining its sequence number.
// Text, other tools, errors and ordinary requests retain their original events.
func (p *siwcAgentProjection) project(kind string, data []byte) ([]byte, bool, error) {
	if p == nil {
		return data, true, nil
	}
	switch kind {
	case "response.output_item.added", "response.output_item.done":
		item := gjson.GetBytes(data, "item")
		converted, name, err := p.projectItem(item)
		if err != nil {
			return nil, false, err
		}
		if name != "" && kind == "response.output_item.added" {
			p.arguments[item.Get("id").String()] = &siwcAgentArguments{declaredCipher: siwcDeclaredMessageCipher(item)}
		}
		if string(converted) != item.Raw {
			data, err = sjson.SetRawBytes(data, "item", converted)
		}
		return data, true, err
	case "response.function_call_arguments.delta", "response.function_call_arguments.done":
		state := p.arguments[gjson.GetBytes(data, "item_id").String()]
		if state == nil || state.declaredCipher {
			return data, true, nil
		}
		if kind == "response.function_call_arguments.done" {
			args, err := p.tools.arguments(gjson.GetBytes(data, "arguments").String(), true)
			if err != nil {
				return nil, false, err
			}
			data, err = sjson.SetBytes(data, "arguments", args)
			return data, true, err
		}
		if state.emitted {
			return data, true, nil
		}
		if !state.append(gjson.GetBytes(data, "delta").String()) {
			return data, false, nil
		}
		args, err := p.tools.arguments(string(state.buffer), true)
		if err != nil {
			return nil, false, err
		}
		state.buffer, state.emitted = nil, true
		data, err = sjson.SetBytes(data, "delta", args)
		return data, true, err
	case "response.completed", "response.incomplete":
		for i, item := range gjson.GetBytes(data, "response.output").Array() {
			converted, _, err := p.projectItem(item)
			if err != nil {
				return nil, false, err
			}
			if string(converted) != item.Raw {
				data, err = sjson.SetRawBytes(data, fmt.Sprintf("response.output.%d", i), converted)
				if err != nil {
					return nil, false, err
				}
			}
		}
	}
	return data, true, nil
}
