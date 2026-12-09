package proxy

import (
	"bytes"
	"encoding/json"

	"github.com/tidwall/gjson"
)

func siwcToolResultType(kind string) bool {
	return kind == "function_call_output" || kind == "custom_tool_call_output"
}

// Inspect quoted protocol labels, skipping over opaque file and tool text
// with the same string-boundary scanner used for large request envelopes.
func siwcMayContainToolCipher(raw []byte, requireToolType bool) bool {
	hasCipher, hasType := false, !requireToolType
	const longestLabel = 2 + 6*len("custom_tool_call_output")
	for {
		start := bytes.IndexByte(raw, '"')
		if start < 0 {
			return false
		}
		end := preparedResponseParser.valueEnd(raw, start)
		token := raw[start:end]
		raw = raw[end:]
		if len(token) < len(`"encrypted_content"`) || len(token) > longestLabel {
			continue
		}
		label := borrowedJSONString(token[1 : len(token)-1])
		if i := bytes.IndexByte(token, '\\'); i >= 0 {
			// These ASCII labels contain only a-z and underscore. JSON
			// quotes, newlines, HTML and non-ASCII escapes cannot match.
			escape := token[i:]
			if len(escape) < 6 || !bytes.HasPrefix(escape, []byte(`\u00`)) || escape[4] < '5' || escape[4] > '7' {
				continue
			}
			label = sessionContextValue(token).Str
		}
		hasCipher = hasCipher || label == "encrypted_content"
		hasType = hasType || siwcToolResultType(label)
		if hasCipher && hasType {
			return true
		}
	}
}

func siwcReadableToolOutput(item map[string]json.RawMessage) (restored, omitted int, unavailable bool) {
	parts, restored, omitted, unavailable := siwcReadableToolParts(item)
	if parts != nil {
		item["output"] = marshalResponseArray(parts)
	}
	return
}

// Only tool output arrays have protocol content parts. Apply scalar changes
// to the private item and return any replacement array as borrowed parts so
// a large readable sibling need not be copied into an intermediate array.
func siwcReadableToolParts(item map[string]json.RawMessage) (parts []json.RawMessage, restored, omitted int, unavailable bool) {
	output := item["output"]
	var kept []json.RawMessage
	array := responseJSONKind(output) == '['
	cipher := item["encrypted_content"]
	hasAlternative := responseJSONKind(cipher) == '"' && string(cipher) != `""`
	inspectParts := array && siwcMayContainToolCipher(output, false)
	if !hasAlternative && !inspectParts {
		return
	}
	canReplace := array || len(output) == 0 || string(output) == "null" || string(output) == `""`
	if inspectParts {
		original := responseArrayView(output)
		kept = original[:0]
		for _, part := range original {
			if responseJSONKind(part) != '{' || !siwcMayContainToolCipher(part, false) {
				kept = append(kept, part)
				continue
			}
			fields, duplicate := responseObjectView(part)
			if sessionContextValue(fields["type"]).Str != "encrypted_content" &&
				!(duplicate && sessionContextValue(validatedJSONMember(part, "type")).Str == "encrypted_content") {
				kept = append(kept, part)
				continue
			}
			if text, ok := siwcReadableToolText(fields["encrypted_content"]); ok {
				kept = append(kept, siwcToolTextPart(text))
				restored++
			} else {
				omitted++
			}
		}
	}
	if array && !inspectParts {
		// A nonempty readable array wins over its alternate ciphertext.
		// Keep the original bytes, including large files and text.
		i := responseSkipSpace(output, responseSkipSpace(output, 0)+1)
		canReplace = output[i] == ']'
	}
	if hasAlternative {
		delete(item, "encrypted_content")
		// A top-level ciphertext is an alternative representation of the
		// result. Prefer the supplied output to avoid duplicating its text.
		if len(kept) == 0 && canReplace {
			if text, ok := siwcReadableToolText(cipher); ok {
				kept = append(kept, siwcToolTextPart(text))
				restored++
			} else {
				omitted++
			}
		} else {
			omitted++
		}
	}
	if restored+omitted == 0 {
		return
	}
	if canReplace {
		unavailable = len(kept) == 0
		parts = kept
	}
	return
}

func siwcReadableToolText(raw json.RawMessage) (string, bool) {
	const prefix = `"` + siwcAgentTextPrefix
	raw = bytes.TrimSpace(raw)
	if !bytes.HasPrefix(raw, []byte(prefix)) && bytes.IndexByte(raw[:min(len(raw), len(prefix))], '\\') < 0 {
		return "", false
	}
	return decodeSIWCAgentText(sessionContextValue(raw).Str)
}

// Project only actual tool result items, before recording them for HTTP/WS
// continuation. Ignore deltas, errors, tool arguments and ordinary output.
func siwcReadableToolEvent(kind string, data []byte) ([]byte, error) {
	var path string
	switch kind {
	case "response.output_item.added", "response.output_item.done":
		path = "item"
	case "response.completed", "response.incomplete":
		path = "response.output"
	default:
		return data, nil
	}
	if !siwcMayContainToolCipher(data, true) {
		return data, nil
	}
	value := gjson.Get(borrowedJSONString(data), path)
	var projected []byte
	last := 0
	var projectErr error
	project := func(item gjson.Result) {
		if !item.IsObject() || !siwcToolResultType(item.Get("type").Str) {
			return
		}
		start, end := item.Index, item.Index+len(item.Raw)
		if start < last || end > len(data) || !siwcMayContainToolCipher(data[start:end], false) ||
			!validRequestJSON(data[start:end]) {
			return
		}
		fields, _ := responseObjectView(data[start:end])
		if parts, restored, omitted, unavailable := siwcReadableToolParts(fields); restored+omitted > 0 {
			if unavailable && kind != "response.output_item.added" {
				projectErr = siwcInvalid("加密工具结果没有可读内容。")
				return
			}
			if unavailable {
				// A later done event supplies the final result. Never publish an
				// unreadable terminal output as an empty successful tool result.
				fields["output"] = json.RawMessage(`[]`)
				parts = nil
			}
			projected = append(projected, data[last:start]...)
			if parts != nil {
				projected = appendSIWCObjectWithArray(projected, fields, "output", parts)
			} else {
				projected = append(projected, marshalResponseObject(fields)...)
			}
			last = end
		}
	}
	if path == "item" {
		project(value)
	} else if value.IsArray() {
		value.ForEach(func(_, item gjson.Result) bool {
			project(item)
			return projectErr == nil
		})
	}
	if projectErr != nil {
		return nil, projectErr
	}
	if last != 0 {
		return append(projected, data[last:]...), nil
	}
	return data, nil
}

func siwcToolTextPart(text string) json.RawMessage {
	part, _ := json.Marshal(struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}{"input_text", text})
	return part
}
