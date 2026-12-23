package proxy

import (
	"bytes"
	"encoding/json"
	"unicode/utf8"

	"github.com/codex2api/internal/jsonview"
)

// An unchanged wire item is backed by an immutable, already validated
// request. Only a shape which the compatibility adapter cannot change may
// be kept opaque until the final write.
type canonicalInputItem []byte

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
	if start >= len(raw)-len(end) {
		return false
	}
	output := raw[start : len(raw)-len(end)]
	// Verify exact boundaries as well as escaping. Embedded names in
	// payload text or extra object fields must never serve as delimiters.
	switch output[0] {
	case '"':
		return responseValueEnd(raw, start) == len(raw)-len(end) && canonicalRequestString(output)
	case '[':
		const prefix = `{"text":`
		const suffix = `,"type":"input_text"}`
		if len(output) < 2 || output[len(output)-1] != ']' {
			return false
		}
		for i := 1; i < len(output)-1; {
			if !bytes.HasPrefix(output[i:], []byte(prefix)) {
				return false
			}
			i += len(prefix)
			if i >= len(output) || output[i] != '"' {
				return false
			}
			stop := responseValueEnd(output, i)
			if !canonicalRequestString(output[i:stop]) || !bytes.HasPrefix(output[stop:], []byte(suffix)) {
				return false
			}
			i = stop + len(suffix)
			if i == len(output)-1 {
				return true
			}
			if i >= len(output) || output[i] != ',' {
				return false
			}
			i++
		}
	}
	return false
}

// Clients also send the same three fields in arbitrary order. A plain
// string result and its ID need no decoding if their wire spellings are
// already canonical. Reject every duplicate, unknown or non-string field.
func canonicalPlainToolOutput(raw json.RawMessage) canonicalInputItem {
	if canBorrowToolOutput(raw) {
		return canonicalInputItem(raw)
	}
	if len(raw) < 4<<10 || raw[0] != '{' {
		return nil
	}
	var id, output []byte
	kind, other := false, false
	if !jsonview.Visit(borrowedJSONString(raw), func(name, value string, start int) bool {
		switch name {
		case "type":
			other = kind || value != `"function_call_output"`
			kind = true
		case "call_id":
			other = id != nil || value[0] != '"'
			id = raw[start : start+len(value)]
		case "output":
			other = output != nil || value[0] != '"'
			output = raw[start : start+len(value)]
		default:
			other = true
		}
		return !other
	}) || other || !kind || !canonicalRequestString(id) || !canonicalRequestString(output) {
		return nil
	}
	out := make([]byte, 0, len(raw)+16)
	out = append(out, `{"call_id":`...)
	out = append(out, id...)
	out = append(out, `,"output":`...)
	out = append(out, output...)
	return append(out, `,"type":"function_call_output"}`...)
}

func prepareResponsesBorrowingToolOutputs(raw []byte, fields map[string]json.RawMessage, opts openAIResponseOptions) ([]byte, bool) {
	borrowMessages := opts.callerTextOnly && len(raw) >= responseProjectionMinBytes && canBorrowMessages(fields)
	if len(raw) < responseProjectionMinBytes || !borrowMessages && !opts.preserveCipher && !bytes.Contains(raw, []byte(`,"type":"function_call_output"}`)) {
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
	var reordered map[int]*messageWireOrder
	hasMessages := false
	for i, item := range items {
		if opts.preserveCipher && protectedEncryptedItem(item) {
			// Identical to keepEncryptedJSON. Never decode or normalize
			// fields inside the protected item, including large numbers.
			if decoded == nil {
				decoded = make([]any, len(items))
			}
			decoded[i] = item
		} else if canonical := canonicalPlainToolOutput(item); canonical != nil {
			if decoded == nil {
				decoded = make([]any, len(items))
			}
			decoded[i] = canonical
		} else if borrowMessages {
			if msg, order := canonicalMessageWire(item); msg != nil {
				if order != nil {
					if reordered == nil {
						reordered = make(map[int]*messageWireOrder)
					}
					reordered[i] = order
				}
				if decoded == nil {
					decoded = make([]any, len(items))
				}
				decoded[i] = msg
				hasMessages = true
			}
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
	if hasMessages && hasResponsesImageGenerationTool(body) {
		// Includes escaped tool types and tools introduced by normalization.
		// Re-run from the untouched body so the adapter can read the prompt.
		return nil, false
	}
	inputs, ok := body["input"].([]any)
	if !ok {
		return nil, false
	}
	wire := make([]json.RawMessage, len(inputs))
	for i, v := range inputs {
		if borrowed, ok := v.(canonicalInputItem); ok {
			wire[i] = json.RawMessage(borrowed)
		} else if protected, ok := v.(json.RawMessage); ok && siwcReplayValueIsCanonical(protected) {
			wire[i] = protected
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
	// An already identical request needs no further materialization.
	// Verify every byte, including ordering and escaping. The normal SW
	// reader is immutable and all account-specific changes use new buffers.
	if len(reordered) == 0 && opts.callerTextOnly && siwcReplayArrayAlreadyCanonical(wire, input) {
		normalized["input"] = input
		if siwcReplayObjectAlreadyCanonical(normalized, raw) {
			return normalizeMarshaledCompactionTrigger(raw, inputs), true
		}
	}
	encoded, _, _ := encodeOrderedArrayFrame(nil, normalized, "input", wire, reordered)
	return normalizeMarshaledCompactionTrigger(encoded, inputs), true
}
