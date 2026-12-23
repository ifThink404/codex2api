package proxy

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/codex2api/internal/jsonview"
	"github.com/tidwall/gjson"
)

// The image generation adapter consumes message text. Decline its common
// forms here and check the actual decoded tools again after normalization.
func canBorrowMessages(fields map[string]json.RawMessage) bool {
	if fields == nil || (fields["tool_choice"] != nil && string(fields["tool_choice"]) != `"auto"`) ||
		bytes.Contains(fields["tools"], []byte("image_generation")) {
		return false
	}
	for _, k := range responsesImageGenerationOptionFields {
		if fields[k] != nil {
			return false
		}
	}
	if len(fields["model"]) > 256 {
		return false
	}
	model := gjson.ParseBytes(fields["model"])
	return model.Type == gjson.String && !isImageOnlyModel(strings.TrimSpace(model.String()))
}

// A candidate has very few fields. Bound the temporary map even when the
// input is an unrelated large object. The enclosing JSON is already valid.
func messageWireFields(raw json.RawMessage, limit int) map[string]json.RawMessage {
	if len(raw) == 0 || raw[0] != '{' {
		return nil
	}
	fields := make(map[string]json.RawMessage, limit)
	valid := true
	if !jsonview.Visit(borrowedJSONString(raw), func(key, value string, start int) bool {
		if len(fields) == limit || len(key) > 16 || fields[key] != nil {
			valid = false
			return false
		}
		fields[key] = raw[start : start+len(value) : start+len(value)]
		return true
	}) || !valid {
		return nil
	}
	return fields
}

// Opaque values must be ordinary strings whose encoding/json representation
// is byte-identical. Nested image URLs, file wrappers, image aliases, extra fields,
// encrypted parts and role conversions all need the compatibility adapter.
func canonicalMessagePart(raw json.RawMessage, assistant bool) map[string]json.RawMessage {
	fields := messageWireFields(raw, 3)
	if len(fields) < 2 {
		return nil
	}
	var dataKey, option string
	switch string(fields["type"]) {
	case `"input_text"`:
		if assistant {
			return nil
		}
		dataKey = "text"
	case `"output_text"`:
		if !assistant {
			return nil
		}
		dataKey = "text"
	case `"input_audio"`, `"audio"`, `"audio_url"`, `"input_video"`, `"video"`, `"video_url"`:
		if assistant {
			return nil
		}
		family := "video"
		switch string(fields["type"]) {
		case `"input_audio"`, `"audio"`, `"audio_url"`:
			family = "audio"
		}
		if !canonicalMediaShape(fields, family) {
			return nil
		}
		// Some adapters normalize an audio or video alias at this stage.
		// Apply the very same type conversion to the small descriptor only.
		if token := fields["type"]; string(token) != `"input_audio"` && string(token) != `"input_video"` {
			small := map[string]any{"type": string(token[1 : len(token)-1])}
			if normalizeResponsesContentItemType(small, "user") {
				if small["type"] != "input_"+family {
					return nil
				}
				fields["type"] = json.RawMessage(`"input_` + family + `"`)
			}
		}
		return fields
	case `"input_image"`:
		if assistant {
			return nil
		}
		dataKey, option = "image_url", "detail"
	case `"input_file"`:
		if assistant {
			return nil
		}
		dataKey, option = "file_data", "filename"
	default:
		return nil
	}
	if !canonicalRequestString(fields[dataKey]) || len(fields) == 3 && (option == "" || !canonicalRequestString(fields[option])) {
		return nil
	}
	return fields
}

// The SW adapter validates these descriptors after request normalization.
// Borrow nested objects only if their keys, whitespace and string escaping
// already match encoding/json exactly. An unusual shape takes the decoder.
func canonicalMediaShape(fields map[string]json.RawMessage, family string) bool {
	if len(fields) == 3 {
		return canonicalRequestString(fields["data"]) && canonicalRequestString(fields["format"])
	}
	if len(fields) != 2 {
		return false
	}
	if raw := fields[family+"_url"]; len(raw) > 0 {
		if raw[0] == '"' {
			return canonicalRequestString(raw)
		}
		wrapped := messageWireFields(raw, 1)
		return len(wrapped) == 1 && canonicalRequestString(wrapped["url"]) && siwcReplayObjectAlreadyCanonical(wrapped, raw)
	}
	raw := fields["input_"+family]
	nested := messageWireFields(raw, 2)
	return len(nested) == 2 && canonicalRequestString(nested["data"]) && canonicalRequestString(nested["format"]) && siwcReplayObjectAlreadyCanonical(nested, raw)
}

// Preserve opaque, already validated strings. For unordered objects,
// emit sorted keys directly into the final request to avoid copying a
// large string into the part, message and then the entire envelope.
type messageWireOrder struct {
	fields map[string]json.RawMessage
	parts  []map[string]json.RawMessage
}

func (m *messageWireOrder) appendTo(out []byte) []byte {
	if len(m.parts) == 0 {
		return appendResponseObject(out, m.fields)
	}
	out = append(out, `{"content":[`...)
	for i, part := range m.parts {
		if i > 0 {
			out = append(out, ',')
		}
		out = appendResponseObject(out, part)
	}
	out = append(out, `],"role":`...)
	out = append(out, m.fields["role"]...)
	if kind := m.fields["type"]; kind != nil {
		out = append(out, `,"type":`...)
		out = append(out, kind...)
	}
	return append(out, '}')
}

// Keep a validated message opaque only when none of its fields can change.
// Pure field reordering is deterministic and needs no decoded base64 buffer.
func canonicalMessageWire(raw json.RawMessage) (canonicalInputItem, *messageWireOrder) {
	if len(raw) < responseProjectionMinBytes {
		return nil, nil
	}
	fields := messageWireFields(raw, 3)
	if len(fields) < 2 || len(fields) == 3 && string(fields["type"]) != `"message"` {
		return nil, nil
	}
	assistant := false
	switch string(fields["role"]) {
	case `"assistant"`:
		assistant = true
	case `"user"`, `"developer"`, `"system"`:
	default:
		return nil, nil
	}
	content := fields["content"]
	if len(content) == 0 {
		return nil, nil
	}
	switch content[0] {
	case '"':
		if !canonicalRequestString(content) {
			return nil, nil
		}
		if siwcReplayObjectAlreadyCanonical(fields, raw) {
			return canonicalInputItem(raw), nil
		}
		return canonicalInputItem(raw), &messageWireOrder{fields: fields}
	case '[':
		var parts []json.RawMessage
		var order []map[string]json.RawMessage
		canonical := true
		valid := true
		if !jsonview.Visit(borrowedJSONString(content), func(_ string, value string, start int) bool {
			if len(parts) >= 64 {
				valid = false
				return false
			}
			rawPart := content[start : start+len(value)]
			part := canonicalMessagePart(rawPart, assistant)
			if part == nil {
				valid = false
				return false
			}
			parts = append(parts, rawPart)
			order = append(order, part)
			canonical = canonical && siwcReplayObjectAlreadyCanonical(part, rawPart)
			return true
		}) || !valid || len(parts) == 0 {
			return nil, nil
		}
		if canonical && siwcReplayArrayAlreadyCanonical(parts, content) && siwcReplayObjectAlreadyCanonical(fields, raw) {
			return canonicalInputItem(raw), nil
		}
		return canonicalInputItem(raw), &messageWireOrder{fields: fields, parts: order}
	default:
		return nil, nil
	}
}
