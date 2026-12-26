package proxy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// This is a portable text envelope, not encryption or an authorization token.
// Codex v2 labels message arguments as encrypted_content on the next request.
// Decode only our envelope and retain user-level message semantics.
const siwcAgentTextPrefix = "c2a-msg-v1:"

// Placeholder substituted for an unrecoverable historical sub-agent task body
// during a compaction round when CODEX_SIWC_COMPACTION_TASK_PLACEHOLDER is on.
const swCompactionTaskPlaceholder = "[历史子智能体任务正文不可用]"

// Process-wide count of compaction rounds that substituted a placeholder for a
// missing historical sub-agent task instead of failing the whole round.
var swCompactionTaskPlaceholders atomic.Uint64

func SWCompactionTaskPlaceholderCount() uint64 { return swCompactionTaskPlaceholders.Load() }

// siwcCompactionTaskPlaceholderEnabled controls whether a compaction round
// substitutes an explicit placeholder for an unrecoverable historical sub-agent
// task body instead of failing the whole round with 400. It defaults to ON:
// compaction is already a lossy summary, and ordinary turns silently omit these
// same blocks today, so a placeholder unblocks stuck sessions without losing
// more information than the status quo. Set
// CODEX_SIWC_COMPACTION_TASK_PLACEHOLDER=0/false/off to restore fail-closed.
func siwcCompactionTaskPlaceholderEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("CODEX_SIWC_COMPACTION_TASK_PLACEHOLDER"))) {
	case "0", "false", "no", "n", "off":
		return false
	default:
		return true
	}
}

type siwcAgentTools struct {
	alias    string
	names    map[string]bool // Declared functions; true only for message-argument adaptation.
	observer *TransportObserver
}

func siwcAgentMessageFunction(name string) bool {
	return name == "spawn_agent" || name == "send_message" || name == "followup_task"
}

// Codex clients emit both collaboration.<tool> and collaboration__<tool>.
func siwcCollaborationLocalName(name string) (string, bool) {
	if local, ok := strings.CutPrefix(name, "collaboration."); ok {
		return local, true
	}
	if local, ok := strings.CutPrefix(name, "collaboration__"); ok {
		return local, true
	}
	return name, false
}

// Accept the plain string schema, an explicit encrypted marker, and the $ref /
// anyOf / oneOf / allOf wrappers that newer Codex clients also emit.
func siwcAgentMessageSchema(message gjson.Result) bool {
	if !message.Exists() {
		return false
	}
	if message.Get("type").Str == "string" || message.Get("encrypted").Bool() || message.Get("$ref").Str != "" {
		return true
	}
	for _, key := range []string{"anyOf", "oneOf", "allOf"} {
		if branches := message.Get(key); branches.IsArray() && len(branches.Array()) > 0 {
			return true
		}
	}
	return false
}

// Structural-only classification for diagnostics. Never retains any content.
func siwcAgentCipherClass(text string) (prefix string, bucket string) {
	switch n := len(text); {
	case n == 0:
		bucket = "empty"
	case n < 64:
		bucket = "lt64"
	case n < 256:
		bucket = "64_255"
	case n < 1024:
		bucket = "256_1023"
	default:
		bucket = "gte1024"
	}
	if strings.HasPrefix(text, "gAAAAA") {
		prefix = "gAAAAA"
	} else {
		prefix = "other"
	}
	return prefix, bucket
}

// siwcLooksLikeProviderCiphertext reports whether a message declared as
// encrypted_function_args:["message"] is genuinely opaque provider ciphertext
// rather than plaintext the upstream mislabeled.
func siwcLooksLikeProviderCiphertext(text string) bool {
	if !utf8.ValidString(text) {
		return true
	}
	if len(text) < 64 || !strings.HasPrefix(text, "gAAAAA") {
		return false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '=' || c == '+' || c == '/') {
			return false
		}
	}
	return true
}

func collectSIWCAgentMessageTools(raw json.RawMessage, namespace string, names map[string]bool, depth int) {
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
			collectSIWCAgentMessageTools(json.RawMessage(tool.Get("tools").Raw), name, names, depth+1)
		} else if kind == "function" {
			local, qualified := name, false
			if namespace == "" {
				local, qualified = siwcCollaborationLocalName(name)
			}
			// A native Codex call without encrypted_function_args defaults to
			// encrypted delivery even if its advertised message is a plain string.
			if (namespace == "collaboration" || qualified) && siwcAgentMessageFunction(local) && siwcAgentMessageSchema(tool.Get("parameters.properties.message")) {
				names[local] = true
			}
		}
		return true
	})
}

func newSIWCAgentTools(names map[string]bool, catalog siwcToolCatalog, observer ...*TransportObserver) *siwcAgentTools {
	if len(names) == 0 {
		return nil
	}
	for identity, namespaces := range catalog {
		if identity.kind != "function" {
			continue
		}
		local := identity.name
		if !namespaces["collaboration"] {
			var qualified bool
			local, qualified = siwcCollaborationLocalName(identity.name)
			if !namespaces[""] || !qualified {
				continue
			}
		}
		if _, declared := names[local]; !declared {
			names[local] = false
		}
	}
	for suffix := 0; ; suffix++ {
		alias := "c2a_collaboration"
		if suffix > 0 {
			alias += fmt.Sprint("_", suffix)
		}
		occupied := false
		for identity, namespaces := range catalog {
			if namespaces[alias] || strings.HasPrefix(identity.name, alias+".") || strings.HasPrefix(identity.name, alias+"__") {
				occupied = true
				break
			}
		}
		if !occupied {
			tools := &siwcAgentTools{alias: alias, names: names}
			if len(observer) > 0 {
				tools.observer = observer[0]
			}
			return tools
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

func swSingleAgentText(content gjson.Result) (string, bool) {
	if content.Type == gjson.String {
		return content.Str, true
	}
	if !content.IsArray() {
		return "", false
	}
	parts := content.Array()
	if len(parts) != 1 {
		return "", false
	}
	switch parts[0].Get("type").Str {
	case "input_text", "output_text", "text":
		v := parts[0].Get("text")
		return v.Str, v.Type == gjson.String
	}
	return "", false
}

// A native readable copy can cover exactly one foreign task body. Mixed
// messages must retain their other parts. A routing header, if present, must
// agree with the complete addressed plaintext message.
func swCopyCoversTask(item gjson.Result, header string) bool {
	content := item.Get("content")
	if top := item.Get("encrypted_content"); top.Exists() {
		return top.Type == gjson.String && top.Str != "" && !strings.HasPrefix(top.Str, siwcAgentTextPrefix) &&
			(!content.Exists() || content.Type == gjson.Null || content.IsArray() && len(content.Array()) == 0)
	}
	parts := content.Array()
	if len(parts) == 2 && parts[0].Get("type").Str == "input_text" && parts[0].Get("text").Str == header {
		parts = parts[1:]
	}
	if !content.IsArray() || len(parts) != 1 || parts[0].Get("type").Str != "encrypted_content" {
		return false
	}
	token := parts[0].Get("encrypted_content")
	return token.Type == gjson.String && token.Str != "" && !strings.HasPrefix(token.Str, siwcAgentTextPrefix)
}

func swAgentMessageForReplay(raw json.RawMessage, diag *siwcRequestAdaptation, index int, redeliveries *swTaskRedeliveries) (json.RawMessage, error) {
	item := gjson.Parse(borrowedJSONString(raw))
	var content []json.RawMessage
	local, unsupported := false, false
	omitted, readable, needsInstruction := false, false, false
	var hasInstruction bool
	addText := func(text string) {
		content = append(content, siwcToolTextPart(text))
		payload := text
		if strings.HasPrefix(text, "Message Type: ") {
			_, payload, _ = strings.Cut(text, "\nPayload:\n")
			// Older headers omit address fields. They can be displayed, but a
			// purported task inside one cannot establish its own recipient.
			if _, _, ok := swAgentPayload(text, item.Get("author").Str, item.Get("recipient").Str); !ok {
				readable = readable || strings.TrimSpace(payload) != ""
				return
			}
		}
		readable = readable || strings.TrimSpace(payload) != ""
		hasInstruction = hasInstruction || !strings.HasPrefix(payload, siwcAgentTextPrefix) && swIndependentText(payload)
	}
	body := item.Get("content")
	decode := func(token string, partIndex int) error {
		if !strings.HasPrefix(token, siwcAgentTextPrefix) {
			text, err := redeliveries.original(item, index, partIndex, token, &needsInstruction)
			if err != nil {
				return err
			}
			if text == "" {
				omitted = true
				return nil
			}
			local = true
			addText(text)
			return nil
		}
		text, ok := decodeSIWCAgentText(token)
		if !ok || text == "" {
			return siwcInvalid("子智能体任务消息封装无效，请重新发送任务。")
		}
		local = true
		addText(text)
		return nil
	}
	if top := item.Get("encrypted_content"); top.Type == gjson.String && top.Str != "" {
		if err := decode(top.Str, -1); err != nil {
			return nil, err
		}
	}
	if body.Type == gjson.String {
		addText(swAgentReadableText(item, body.Str))
	}
	if body.Type != gjson.Null && body.Type != gjson.String && !body.IsArray() {
		unsupported = true
	}
	if body.IsArray() {
		for i, part := range body.Array() {
			switch part.Get("type").Str {
			case "encrypted_content":
				if err := decode(part.Get("encrypted_content").Str, i); err != nil {
					return nil, err
				}
			case "input_text", "output_text", "text":
				text := part.Get("text")
				if text.Type != gjson.String {
					unsupported = true
				} else {
					addText(swAgentReadableText(item, text.Str))
				}
			case "input_image", "input_file":
				content = append(content, json.RawMessage(part.Raw))
				readable = true
			default:
				unsupported = true
			}
		}
	}
	if (local || omitted) && unsupported {
		return nil, siwcInvalid("子智能体消息包含无法转发的内容类型。")
	}
	if needsInstruction && !hasInstruction {
		failure := &swTaskFailure{
			Reason: "no_executable_task", Frame: redeliveries.frame, Index: index,
			InputItems: redeliveries.offset + len(redeliveries.items), WireOffset: redeliveries.offset,
			HasID: item.Get("id").Str != "",
		}
		if redeliveries.compaction {
			if !siwcCompactionTaskPlaceholderEnabled() {
				failure.Reason = "strict_history"
				failure.StrictHistory = true
				redeliveries.failure = failure
				return nil, swTaskInvalid(index)
			}
			// Opt-in degradation: keep the compaction round alive with an
			// explicit placeholder rather than failing the whole request.
			content = append(content, siwcToolTextPart(swCompactionTaskPlaceholder))
			readable = true
			redeliveries.placeholders++
			swCompactionTaskPlaceholders.Add(1)
		} else {
			redeliveries.failure = failure
			redeliveries.unexecuted = &swUnexecutedTask{index: index}
		}
	}
	if omitted && !diag.preserveEncrypted {
		diag.OpaqueHistoryOmitted++
	}
	// An address ending at Payload: is metadata, not a blank user task.
	if (omitted && !readable) || len(content) == 0 {
		return nil, nil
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
	localName, qualified := name, false
	if namespace == "" {
		if local, ok := strings.CutPrefix(name, from+"."); ok {
			localName, qualified = local, true
		} else if local, ok := strings.CutPrefix(name, from+"__"); ok {
			localName, qualified = local, true
		}
	}
	if namespace != from && !qualified {
		return raw, "", nil
	}
	messageTool, declared := a.names[localName]
	if !declared {
		return raw, "", nil
	}
	if namespace == from {
		raw, err = sjson.SetBytes(raw, "namespace", to)
	} else {
		raw, err = sjson.SetBytes(raw, "name", to+"."+localName)
	}
	// The declaration renames the entire namespace, including wait_agent and
	// list_agents. Only delivery calls need argument buffering and conversion.
	if err != nil || !messageTool {
		return raw, "", err
	}
	arguments := gjson.GetBytes(raw, "arguments")
	// On the response path never trust an upstream encrypted_function_args
	// declaration for these three delivery tools: C2A cannot decrypt provider
	// ciphertext on later turns, so passing native ciphertext through leaves an
	// unrecoverable foreign agent_message in client history. Always emit the
	// portable c2a-msg-v1: envelope and normalize encrypted_function_args to an
	// explicit empty list (Codex router.rs treats missing/null as encrypted).
	// The outbound path keeps its declaredCipher gate so a legacy protected
	// function_call still satisfies strict encrypted-history preservation.
	if arguments.Type == gjson.String && arguments.String() != "" && (!declaredCipher || !outbound) {
		if !outbound && declaredCipher {
			message := gjson.Get(arguments.Str, "message").Str
			a.recordDeclaredCipher(message)
			// Never let genuinely opaque provider ciphertext enter client
			// history silently; fail this turn so the parent resends it.
			if siwcLooksLikeProviderCiphertext(message) {
				return nil, "", siwcInvalid("上游返回了无法解密的子智能体任务密文，请重新发送该任务。")
			}
		}
		converted, failure := a.arguments(arguments.String(), !outbound)
		if failure != nil {
			return nil, "", failure
		}
		if converted != arguments.Str {
			raw, err = sjson.SetBytes(raw, "arguments", converted)
			if err != nil {
				return raw, "", err
			}
		}
		// Codex retains a readable message only when this field is an explicit
		// empty list. Older parents can replay the same local packet inside an
		// encrypted_content part. Never label provider ciphertext.
		if !outbound && gjson.Get(converted, "message").Type == gjson.String {
			raw, err = clearSIWCDeclaredMessageCipher(raw)
		}
		if outbound && converted != arguments.Str && gjson.GetBytes(raw, "encrypted_function_args").Raw == "[]" {
			raw, err = sjson.DeleteBytes(raw, "encrypted_function_args")
		}
	}
	return raw, localName, err
}

// recordDeclaredCipher publishes structural-only counters (never any content)
// so operators can measure how often upstream still declares message cipher.
func (a *siwcAgentTools) recordDeclaredCipher(message string) {
	if a == nil || a.observer == nil {
		return
	}
	prefix, bucket := siwcAgentCipherClass(message)
	class := prefix + ":" + bucket
	a.observer.update(func(d *UpstreamTransportDiagnostic) {
		if d.SIWC == nil {
			return
		}
		d.SIWC.Adaptation.AgentCipherDeclared++
		d.SIWC.Adaptation.AgentCipherPrefixClass = class
	})
}

// clearSIWCDeclaredMessageCipher removes "message" from encrypted_function_args
// on a client-bound delivery call. Missing, null and other non-array values are
// normalized to an explicit [] because Codex's router only treats an explicit
// empty array as plaintext delivery.
func clearSIWCDeclaredMessageCipher(raw []byte) ([]byte, error) {
	field := gjson.GetBytes(raw, "encrypted_function_args")
	if !field.Exists() || !field.IsArray() {
		return sjson.SetRawBytes(raw, "encrypted_function_args", []byte("[]"))
	}
	entries := field.Array()
	kept := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Type == gjson.String && entry.Str == "message" {
			continue
		}
		kept = append(kept, entry.Raw)
	}
	return sjson.SetRawBytes(raw, "encrypted_function_args", []byte("["+strings.Join(kept, ",")+"]"))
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
		if state == nil {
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
