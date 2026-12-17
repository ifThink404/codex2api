package proxy

import (
	"encoding/json"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func requestOutputFormat(root gjson.Result) gjson.Result {
	if format := root.Get("text.format"); format.Exists() {
		return format.Get("type")
	}
	return root.Get("response_format.type")
}

func isHostedWebSearchType(kind string) bool {
	switch kind {
	case "web_search", "web_search_preview", "web_search_preview_2025_03_11", "web_search_2025_08_26":
		return true
	}
	return false
}

// A socket opened without hosted search can reject a later declaration.
// Use real tool declarations, never strings in tool results or user text.
func swRequestsHostedSearch(body []byte) bool {
	root := gjson.Parse(borrowedJSONString(body))
	return requestOutputFormat(root).Str != "json_object" && declaresSIWCWebSearch(root.Get("tools"), 0)
}

type siwcSearchToolSet struct{ hosted, other bool }

// Check declarations only. An ordinary function can be named web_search, and
// a schema or tool result can contain an arbitrary nested "tools" property.
func declaresSIWCWebSearch(tools gjson.Result, depth int) bool {
	if !tools.IsArray() || depth > 16 {
		return false
	}
	found := false
	tools.ForEach(func(_, tool gjson.Result) bool {
		kind := tool.Get("type").String()
		found = isHostedWebSearchType(kind) || (kind == "namespace" && declaresSIWCWebSearch(tool.Get("tools"), depth+1))
		return !found
	})
	return found
}

func siwcItemDeclaresWebSearch(item map[string]json.RawMessage) bool {
	if len(item["tools"]) == 0 {
		return false
	}
	switch gjson.ParseBytes(item["type"]).String() {
	case "message", "":
		role := gjson.ParseBytes(item["role"]).String()
		if role != "developer" && role != "system" {
			return false
		}
	case "additional_tools", "tool_search_output":
	default:
		return false
	}
	return declaresSIWCWebSearch(gjson.Parse(borrowedJSONString(item["tools"])), 0)
}

// The full catalog includes prefix declarations omitted from this WS frame.
// A forced selector can also refer to live-only state on the producing socket.
func (s siwcSearchToolSet) selection(raw json.RawMessage) (enabled, required bool) {
	if len(raw) == 0 {
		return s.hosted, false
	}
	choice := gjson.ParseBytes(raw)
	if choice.Type == gjson.String {
		switch choice.Str {
		case "none":
			return false, false
		case "required":
			return s.hosted, s.hosted && !s.other
		default:
			return s.hosted, false
		}
	}
	kind := choice.Get("type").String()
	switch {
	case isHostedWebSearchType(kind):
		return true, true
	case kind == "allowed_tools":
		var permitted siwcSearchToolSet
		choice.Get("tools").ForEach(func(_, tool gjson.Result) bool {
			if isHostedWebSearchType(tool.Get("type").String()) {
				permitted.hosted = true
			} else {
				permitted.other = true
			}
			return true
		})
		return permitted.hosted, permitted.hosted && !permitted.other && choice.Get("mode").String() == "required"
	case kind == "":
		return s.hosted, false
	default:
		return false, false
	}
}

func siwcUsesJSONObject(root map[string]json.RawMessage) bool {
	format := gjson.GetBytes(root["text"], "format")
	if !format.Exists() {
		format = gjson.ParseBytes(root["response_format"])
	}
	return format.Get("type").String() == "json_object"
}

// Apply the existing JSON-mode fallback after filtering every declaration.
// An embedded function can still satisfy a required choice.
func adaptSIWCWebSearchFormat(root map[string]json.RawMessage, hasTools bool, diag *siwcRequestAdaptation) error {
	choice := gjson.ParseBytes(root["tool_choice"])
	choiceKind := choice.Get("type").String()
	if choice.Type == gjson.String {
		choiceKind = choice.Str
	}
	if isHostedWebSearchType(choiceKind) {
		root["tool_choice"] = json.RawMessage(`"none"`)
		if hasTools {
			root["tool_choice"] = json.RawMessage(`"auto"`)
		}
		diag.WebSearchToolChoiceAdjusted = true
	} else if diag.WebSearchToolsOmittedForJSON > 0 && choice.Type == gjson.String && choice.Str == "required" && !hasTools {
		root["tool_choice"] = json.RawMessage(`"none"`)
		diag.WebSearchToolChoiceAdjusted = true
	} else if choiceKind == "allowed_tools" {
		if allowed := omitHostedWebSearch(choice.Get("tools")); allowed != nil {
			if string(allowed) == "[]" {
				root["tool_choice"] = json.RawMessage(`"none"`)
			} else {
				var err error
				root["tool_choice"], err = sjson.SetRawBytes(root["tool_choice"], "tools", allowed)
				if err != nil {
					return err
				}
			}
			diag.WebSearchToolChoiceAdjusted = true
		}
	}
	if diag.WebSearchToolsOmittedForJSON == 0 && !diag.WebSearchToolChoiceAdjusted {
		return nil
	}
	omitSIWCSearchSources(root)
	return keepSIWCSearchJSONFormat(root)
}

func keepSIWCSearchJSONFormat(root map[string]json.RawMessage) error {
	legacy, ok := root["response_format"]
	if !ok || gjson.GetBytes(root["text"], "format").Exists() {
		return nil
	}
	// Chat's nested json_schema envelope becomes a flat Responses format.
	// Edit the raw JSON so integer-valued schema constraints remain exact.
	if format := gjson.ParseBytes(legacy); format.Get("type").Str == "json_schema" {
		if schema := format.Get("json_schema"); schema.IsObject() {
			var err error
			legacy, err = sjson.SetBytes([]byte(schema.Raw), "type", "json_schema")
			if err != nil {
				return err
			}
		}
	}
	text, err := sjson.SetRawBytes(root["text"], "format", legacy)
	if err == nil {
		root["text"] = text
		delete(root, "response_format")
	}
	return err
}

func omitHostedWebSearch(tools gjson.Result) json.RawMessage {
	if !tools.IsArray() {
		return nil
	}
	out := make([]byte, 0, len(tools.Raw))
	out = append(out, '[')
	removed := false
	tools.ForEach(func(_, tool gjson.Result) bool {
		if isHostedWebSearchType(tool.Get("type").String()) {
			removed = true
			return true
		}
		if len(out) > 1 {
			out = append(out, ',')
		}
		out = append(out, tool.Raw...)
		return true
	})
	if !removed {
		return nil
	}
	return append(out, ']')
}
