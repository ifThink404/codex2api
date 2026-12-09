package proxy

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Borrow validated envelope values instead of copying/scanning the complete
// history for each capability field. Keep the original mutation order and
// sjson encoding so changed requests also retain the existing wire format.
// Malformed/duplicate root envelopes use the original best-effort path.
func stripResponsesImageGenerationCapabilitiesView(body []byte) ([]byte, bool) {
	return stripImageGenerationView(body, true)
}

func stripImageGenerationView(body []byte, removeBridge bool) ([]byte, bool) {
	raw := bytes.TrimSpace(body)
	if len(raw) == 0 || raw[0] != '{' || !gjson.ValidBytes(body) {
		return nil, false
	}
	root, duplicates := responseObjectView(raw)
	if duplicates {
		return nil, false
	}
	if tools := gjson.ParseBytes(root["tools"]); tools.IsArray() {
		if kept, removed := stripImageGenerationToolsFromArray(tools.Array()); removed {
			if len(kept) == 0 {
				body, _ = sjson.DeleteBytes(body, "tools")
			} else {
				body, _ = sjson.SetBytes(body, "tools", kept)
			}
		}
	}
	if input := root["input"]; len(input) > 0 && input[0] == '[' {
		items := responseArrayView(input)
		var keptItems []json.RawMessage
		for index, item := range items {
			var keptTools []json.RawMessage
			removed := false
			if strings.TrimSpace(gjson.ParseBytes(validatedJSONMember(item, "type")).String()) == "additional_tools" {
				if nested := gjson.ParseBytes(validatedJSONMember(item, "tools")); nested.IsArray() {
					keptTools, removed = stripImageGenerationToolsFromArray(nested.Array())
				}
			}
			if !removed {
				if keptItems != nil {
					keptItems = append(keptItems, item)
				}
				continue
			}
			if keptItems == nil {
				keptItems = make([]json.RawMessage, 0, len(items))
				keptItems = append(keptItems, items[:index]...)
			}
			if len(keptTools) == 0 {
				continue
			}
			rebuilt, err := sjson.SetBytes(item, "tools", keptTools)
			if err == nil {
				keptItems = append(keptItems, rebuilt)
			} else {
				keptItems = append(keptItems, item)
			}
		}
		if keptItems != nil {
			body, _ = sjson.SetBytes(body, "input", keptItems)
		}
	}

	choice := gjson.ParseBytes(root["tool_choice"])
	var target string
	if choice.Type == gjson.String {
		target = strings.TrimSpace(choice.String())
	} else {
		target = strings.TrimSpace(choice.Get("type").String())
		if target == "namespace" {
			target = strings.TrimSpace(choice.Get("name").String())
		}
	}
	if strings.EqualFold(target, "image_generation") || strings.EqualFold(target, "image_gen") {
		body, _ = sjson.DeleteBytes(body, "tool_choice")
	}
	if !removeBridge {
		return body, true
	}
	if instructions := gjson.ParseBytes(root["instructions"]).String(); strings.Contains(instructions, codexImageGenerationBridgeMarker) {
		cleaned := strings.ReplaceAll(instructions, "\n\n"+codexImageGenerationBridgeText, "")
		cleaned = strings.TrimSpace(strings.ReplaceAll(cleaned, codexImageGenerationBridgeText, ""))
		if cleaned == "" {
			body, _ = sjson.DeleteBytes(body, "instructions")
		} else {
			body, _ = sjson.SetBytes(body, "instructions", cleaned)
		}
	}
	return body, true
}
