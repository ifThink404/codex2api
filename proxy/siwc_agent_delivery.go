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
	if encode {
		text = siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte(text))
	} else {
		var ok bool
		text, ok = decodeSIWCAgentText(text)
		if !ok {
			return raw, nil
		}
	}
	return sjson.Set(raw, "message", text)
}

func (a *siwcAgentTools) call(raw []byte, outbound bool) ([]byte, string, error) {
	if a == nil || gjson.GetBytes(raw, "type").String() != "function_call" {
		return raw, "", nil
	}
	from, to := "collaboration", a.alias
	if !outbound {
		from, to = to, from
	}
	namespace, name := gjson.GetBytes(raw, "namespace").String(), gjson.GetBytes(raw, "name").String()
	var err error
	if namespace == from {
		raw, err = sjson.SetBytes(raw, "namespace", to)
	} else if namespace == "" && strings.HasPrefix(name, from+".") {
		name = strings.TrimPrefix(name, from+".")
		raw, err = sjson.SetBytes(raw, "name", to+"."+name)
	} else {
		return raw, "", nil
	}
	if err != nil || !a.names[name] {
		return raw, "", err
	}
	arguments := gjson.GetBytes(raw, "arguments")
	if arguments.Type == gjson.String && arguments.String() != "" {
		converted, failure := a.arguments(arguments.String(), !outbound)
		if failure != nil {
			return nil, "", failure
		}
		raw, err = sjson.SetBytes(raw, "arguments", converted)
	}
	return raw, name, err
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
		converted, name, err := p.tools.call([]byte(item.Raw), false)
		if err != nil {
			return nil, false, err
		}
		if name != "" && kind == "response.output_item.added" {
			p.arguments[item.Get("id").String()] = &siwcAgentArguments{}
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
			converted, _, err := p.tools.call([]byte(item.Raw), false)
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
