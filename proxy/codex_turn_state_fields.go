package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/tidwall/gjson"
)

type turnStateReplacer func(value, carrier string) (string, error)

func isTurnStateField(key string) bool {
	// Each matched ASCII character needs at least one input byte,
	// including Unicode simple-fold equivalents.
	return len(key) >= len("x-codex-turn-state") && strings.EqualFold(strings.ReplaceAll(key, "_", "-"), "x-codex-turn-state")
}

func isTurnStateContainer(key string) bool {
	if len(key) < len("headers") {
		return false
	}
	var lower [len("x-codex-turn-metadata")]byte
	if len(key) <= len(lower) {
		for i := 0; i < len(key); i++ {
			c := key[i]
			if c >= 0x80 {
				return turnStateContainerName(strings.ToLower(strings.ReplaceAll(key, "_", "-")))
			}
			if c == '_' {
				c = '-'
			} else if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			lower[i] = c
		}
		return turnStateContainerName(string(lower[:len(key)]))
	}
	return turnStateContainerName(strings.ToLower(strings.ReplaceAll(key, "_", "-")))
}

func turnStateContainerName(name string) bool {
	switch name {
	case "headers", "metadata", "client-metadata", "x-codex-turn-metadata":
		return true
	}
	return false
}

// Only protocol envelopes and their metadata are traversed. Input/output,
// generated text, tool arguments and schemas are never interpreted as state.
// RawMessage preserves unrelated payloads and integer precision. Duplicate keys
// are normalized before both validation and rewriting, using the same semantics.
func rewriteTurnStateFields(raw []byte, carrier string, control bool, depth int, replace turnStateReplacer) ([]byte, bool, error) {
	return rewriteTurnStateFieldsChecked(raw, carrier, control, depth, replace, false)
}

// validated is only inherited by children of the same validated JSON value.
// JSON encoded inside a string is a new trust boundary and is validated anew.
func rewriteTurnStateFieldsChecked(raw []byte, carrier string, control bool, depth int, replace turnStateReplacer, validated bool) ([]byte, bool, error) {
	if depth > 64 {
		return nil, true, nil // discard an uninspectable control subtree
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw, false, nil
	}
	if trimmed[0] == '"' && control {
		value := gjson.ParseBytes(raw)
		decoded := strings.TrimSpace(value.String())
		if !strings.HasPrefix(decoded, "{") && !strings.HasPrefix(decoded, "[") {
			return raw, false, nil
		}
		if !gjson.Valid(decoded) {
			return nil, true, nil
		}
		out, changed, err := rewriteTurnStateFieldsChecked([]byte(decoded), carrier, true, depth+1, replace, false)
		if err != nil || out == nil {
			return out, changed, err
		}
		if !changed {
			return raw, false, nil
		}
		encoded, err := json.Marshal(string(out))
		return encoded, true, err
	}
	if trimmed[0] == '[' && control {
		if !validated && !validRequestJSON(raw) {
			return nil, true, nil
		}
		items := responseArrayView(raw)
		changed := false
		for i, item := range items {
			out, modified, err := rewriteTurnStateFieldsChecked(item, carrier+"[]", true, depth+1, replace, true)
			if err != nil {
				return nil, false, err
			}
			if modified {
				changed = true
				if out == nil {
					out = []byte("null")
				}
				items[i] = out
			}
		}
		if !changed {
			return raw, false, nil
		}
		return marshalResponseArray(items), true, nil
	}
	if trimmed[0] != '{' {
		return raw, false, nil
	}
	if !validated && !validRequestJSON(raw) {
		var object map[string]json.RawMessage
		err := json.Unmarshal(raw, &object)
		return nil, false, err
	}
	object, changed := responseObjectView(raw)
	modified, err := rewriteTurnStateObject(object, carrier, control, depth, replace)
	if err != nil {
		return nil, false, err
	}
	if !changed && !modified {
		return raw, false, nil
	}
	return marshalResponseObject(object), true, nil
}

// The caller owns this envelope map. Its values borrow an immutable, validated
// body; replacing fields never changes the source, even on a later retry.
func rewriteTurnStateObject(object map[string]json.RawMessage, carrier string, control bool, depth int, replace turnStateReplacer) (bool, error) {
	changed := false
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		item := object[key]
		path := carrier + "." + key
		if isTurnStateField(key) {
			out, err := rewriteTurnStateValue(item, path, replace)
			if err != nil {
				return false, err
			}
			if out == nil {
				delete(object, key)
				changed = true
			} else if !bytes.Equal(item, out) {
				object[key] = out
				changed = true
			}
			continue
		}
		childControl := control || isTurnStateContainer(key)
		if !childControl && !strings.EqualFold(key, "response") {
			continue
		}
		// These are data even when embedded in protocol metadata.
		switch strings.ToLower(key) {
		case "input", "output", "content", "arguments", "tools", "parameters", "schema", "text", "delta":
			continue
		}
		out, modified, err := rewriteTurnStateFieldsChecked(item, path, childControl, depth+1, replace, true)
		if err != nil {
			return false, err
		}
		if modified {
			changed = true
			if out == nil {
				delete(object, key)
			} else {
				object[key] = out
			}
		}
	}
	return changed, nil
}

func rewriteTurnStateValue(raw []byte, carrier string, replace turnStateReplacer) ([]byte, error) {
	value := gjson.ParseBytes(raw)
	array := value.IsArray()
	if array {
		values := value.Array()
		if len(values) != 1 {
			return nil, nil
		}
		value = values[0]
	}
	if value.Type != gjson.String || strings.TrimSpace(value.String()) == "" {
		return nil, nil
	}
	replacement, err := replace(value.String(), carrier)
	if err != nil || replacement == "" {
		return nil, err
	}
	if array {
		return json.Marshal([]string{replacement})
	}
	return json.Marshal(replacement)
}

func rewriteTurnStateHeaders(headers http.Header, carrier string, replace turnStateReplacer) (http.Header, error) {
	out := headers.Clone()
	var stateValues []string
	for key, values := range headers {
		if isTurnStateField(key) {
			delete(out, key)
			if len(values) == 0 {
				continue
			}
			mapped := make([]string, 0, len(values))
			for _, value := range values {
				if strings.TrimSpace(value) == "" {
					continue
				}
				replacement, err := replace(value, carrier+"."+key)
				if err != nil {
					return nil, err
				}
				if replacement != "" {
					mapped = append(mapped, replacement)
				}
			}
			if len(mapped) > 0 {
				stateValues = append(stateValues, mapped...)
			}
		} else if isTurnStateContainer(key) {
			cleaned := make([]string, 0, len(values))
			for _, value := range values {
				if !gjson.Valid(value) {
					continue
				}
				raw, _, err := rewriteTurnStateFields([]byte(value), carrier+"."+key, true, 0, replace)
				if err != nil {
					return nil, err
				}
				if raw != nil {
					cleaned = append(cleaned, string(raw))
				}
			}
			if len(cleaned) == 0 {
				delete(out, key)
			} else {
				out[key] = cleaned
			}
		}
	}
	if len(stateValues) > 0 {
		out[http.CanonicalHeaderKey(codexTurnStateHeader)] = stateValues
	}
	return out, nil
}

// ClearCodexTurnStateHeaders is also used by WS handshake/frame reset paths.
// It removes state inside metadata headers as well as the dedicated header.
func ClearCodexTurnStateHeaders(headers http.Header) {
	cleaned, _ := rewriteTurnStateHeaders(headers, "request_header", func(string, string) (string, error) { return "", nil })
	for key := range headers {
		delete(headers, key)
	}
	for key, values := range cleaned {
		headers[key] = values
	}
}

func rewriteRequestTurnState(body []byte, headers http.Header, replace func(string, string) string) ([]byte, http.Header) {
	return rewriteRequestTurnStateChecked(body, headers, replace, false)
}

func rewriteRequestTurnStateChecked(body []byte, headers http.Header, replace func(string, string) string, validated bool) ([]byte, http.Header) {
	mapper := func(value, carrier string) (string, error) { return replace(value, carrier), nil }
	headers, _ = rewriteTurnStateHeaders(headers, "request_header", mapper)
	if len(body) == 0 {
		return body, headers
	}
	out, _, err := rewriteTurnStateFieldsChecked(body, "request_metadata", false, 0, mapper, validated)
	if err != nil {
		return nil, headers
	}
	return out, headers
}
