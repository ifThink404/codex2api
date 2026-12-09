package proxy

import (
	"bytes"
	"encoding/json"
	"unicode/utf8"
)

// A plain function output has no fields consumed by the OpenAI Responses
// compatibility adapter. For an already canonical item, borrow the entire
// validated envelope until the final request is written.
type canonicalToolOutput []byte

// raw is one validated JSON string. Check whether decoding and marshaling
// the string with encoding/json would reproduce exactly these bytes.
func canonicalRequestString(raw []byte) bool {
	if len(raw) < 2 || raw[0] != '"' || !utf8.Valid(raw) || bytes.IndexByte(raw, '<') >= 0 || bytes.IndexByte(raw, '>') >= 0 || bytes.IndexByte(raw, '&') >= 0 ||
		bytes.Contains(raw, []byte("\u2028")) || bytes.Contains(raw, []byte("\u2029")) {
		return false
	}
	for pos := 1; pos < len(raw)-1; {
		j := bytes.IndexByte(raw[pos:len(raw)-1], '\\')
		if j < 0 {
			break
		}
		pos += j + 1
		switch raw[pos] {
		case '"', '\\', 'b', 'f', 'n', 'r', 't':
			pos++
		case 'u':
			switch string(raw[pos+1 : pos+5]) {
			case "003c", "003e", "0026", "2028", "2029":
				pos += 5
			default:
				return false
			}
		default:
			return false
		}
	}
	return true
}

func canBorrowToolOutput(raw []byte) bool {
	const first = `{"call_id":`
	const middle = `,"output":`
	const end = `,"type":"function_call_output"}`
	if len(raw) < 4<<10 || !bytes.HasPrefix(raw, []byte(first)) || !bytes.HasSuffix(raw, []byte(end)) {
		return false
	}
	idEnd := responseValueEnd(raw, len(first))
	if !canonicalRequestString(raw[len(first):idEnd]) || !bytes.HasPrefix(raw[idEnd:], []byte(middle)) {
		return false
	}
	start := idEnd + len(middle)
	if start >= len(raw)-len(end) || raw[start] != '"' {
		return false
	}
	stringEnd := responseValueEnd(raw, start)
	return stringEnd == len(raw)-len(end) && canonicalRequestString(raw[start:stringEnd])
}

func prepareResponsesBorrowingToolOutputs(raw []byte, fields map[string]json.RawMessage, opts openAIResponseOptions) ([]byte, bool) {
	if len(raw) < 32<<10 || !bytes.Contains(raw, []byte(`,"type":"function_call_output"}`)) {
		return nil, false
	}
	if fields == nil {
		if !validRequestJSON(raw) {
			return nil, false
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return nil, false
		}
		var duplicates bool
		fields, duplicates = responseObjectView(trimmed)
		if duplicates {
			return nil, false
		}
	}
	input := fields["input"]
	if len(input) == 0 || input[0] != '[' {
		return nil, false
	}
	items := responseArrayView(input)
	var decoded []any
	for i, item := range items {
		if canBorrowToolOutput(item) {
			if decoded == nil {
				decoded = make([]any, len(items))
			}
			decoded[i] = canonicalToolOutput(item)
		}
	}
	if decoded == nil {
		return nil, false
	}
	for i, item := range items {
		if decoded[i] == nil {
			decoded[i], _ = decodeValidatedRequestValue(item, 0, 2)
		}
	}
	body := make(map[string]any, len(fields))
	for k, v := range fields {
		if k != "input" {
			body[k], _ = decodeValidatedRequestValue(v, 0, 1)
		}
	}
	body["input"] = decoded
	normalizeOpenAIResponsesObject(body, opts)
	inputs, ok := body["input"].([]any)
	if !ok {
		return nil, false
	}
	wire := make([]json.RawMessage, len(inputs))
	for i, v := range inputs {
		if borrowed, ok := v.(canonicalToolOutput); ok {
			wire[i] = json.RawMessage(borrowed)
		} else {
			data, err := json.Marshal(v)
			if err != nil {
				return nil, false
			}
			wire[i] = data
		}
	}
	normalized := make(map[string]json.RawMessage, len(body))
	for k, v := range body {
		if k != "input" {
			data, err := json.Marshal(v)
			if err != nil {
				return nil, false
			}
			normalized[k] = data
		}
	}
	encoded := (&siwcPreparedRequest{fields: normalized, input: wire}).marshal()
	return normalizeMarshaledCompactionTrigger(encoded, inputs), true
}
