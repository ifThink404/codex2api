package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/codex2api/internal/jsonview"
)

func siwcBoundedHistoryJSON(raw []byte) (any, bool) {
	if len(raw) > siwcEvidenceItemBytes || !utf8.Valid(raw) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	budget := 512
	value, ok := siwcComparableJSON(d, 0, &budget)
	if !ok {
		return nil, false
	}
	_, err := d.Token()
	return value, err == io.EOF
}

// Equality evidence is bounded to the existing small history tail. It never
// retains prompts or attachments, and unknown fields participate in the hash.
// Unlike a plain JSON unmarshal, reject duplicate keys instead of choosing a
// winner that may differ from the upstream parser. Keep numbers as JSON text.
func siwcContinuationFingerprint(raw []byte) ([32]byte, bool) {
	return siwcHistoryFingerprint(raw, false)
}

func siwcHistoryFingerprint(raw []byte, keyOnly bool) ([32]byte, bool) {
	value, ok := siwcBoundedHistoryJSON(raw)
	if !ok {
		return [32]byte{}, false
	}
	item, ok := value.(map[string]any)
	if !ok {
		return [32]byte{}, false
	}
	// Completed encrypted reasoning is authoritative: its ciphertext uniquely
	// binds the reasoning payload. Optional output-only handles/defaults (id and
	// empty readable content) are commonly omitted or re-projected by clients on
	// replay and carry no extra history. Do not generalize this to null,
	// summaries, unencrypted items, messages or tool outputs.
	if encrypted, _ := item["encrypted_content"].(string); item["type"] == "reasoning" && encrypted != "" {
		if content, ok := item["content"].([]any); ok && len(content) == 0 {
			delete(item, "content")
		}
		if _, ok := item["id"].(string); ok {
			delete(item, "id")
		}
	}
	// Completed output items are commonly replayed without output-only defaults.
	// This affects comparison only. Never ignore an incomplete status, actual
	// annotations/logprobs, message phase, tool arguments or unknown fields.
	outputItem := item["type"] == "function_call" || item["type"] == "custom_tool_call" || item["type"] == "reasoning" ||
		(item["type"] == "message" && item["role"] == "assistant")
		// Only the prompt-key proof can omit an output handle. The WS
	// continuation proof still includes it.
	if keyOnly && !outputItem {
		return [32]byte{}, false
	}
	if keyOnly {
		if _, ok := item["id"].(string); ok {
			delete(item, "id")
		}
	}
	if outputItem && item["status"] == "completed" {
		delete(item, "status")
	}
	if item["type"] == "message" && item["role"] == "assistant" {
		if parts, ok := item["content"].([]any); ok {
			for _, value := range parts {
				part, ok := value.(map[string]any)
				if !ok || part["type"] != "output_text" {
					continue
				}
				for _, key := range []string{"annotations", "logprobs"} {
					if values, ok := part[key].([]any); ok && len(values) == 0 {
						delete(part, key)
					}
				}
			}
		}
	}
	canonical, err := json.Marshal(item)
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(canonical), true
}

func siwcComparableJSON(decoder *json.Decoder, depth int, remaining *int) (any, bool) {
	*remaining--
	if depth > 32 || *remaining < 0 {
		return nil, false
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, false
	}
	delimiter, composite := token.(json.Delim)
	if !composite {
		if text, ok := token.(string); ok && strings.ContainsRune(text, utf8.RuneError) {
			// encoding/json replaces malformed surrogate escapes. They are not
			// evidence that two upstream values have the same meaning.
			return nil, false
		}
		return token, true
	}
	switch delimiter {
	case '{':
		value := make(map[string]any)
		for decoder.More() {
			keyToken, err := decoder.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok || strings.ContainsRune(key, utf8.RuneError) {
				return nil, false
			}
			if _, duplicate := value[key]; duplicate {
				return nil, false
			}
			child, ok := siwcComparableJSON(decoder, depth+1, remaining)
			if !ok {
				return nil, false
			}
			value[key] = child
		}
		end, err := decoder.Token()
		return value, err == nil && end == json.Delim('}')
	case '[':
		value := make([]any, 0)
		for decoder.More() {
			child, ok := siwcComparableJSON(decoder, depth+1, remaining)
			if !ok {
				return nil, false
			}
			value = append(value, child)
		}
		end, err := decoder.Token()
		return value, err == nil && end == json.Delim(']')
	default:
		return nil, false
	}
}

// A large call or a batch of parallel calls may fall outside the diagnostic
// evidence tail. For SW replay only, prove one precise representation change
// against the original item hash. Never relax an ID, a payload or a tool name.
const (
	siwcCallReplayTail   = siwcEvidenceItems
	siwcCallReplayBudget = 256 << 10
)

// raw is a validated, normalized SW input item. Envelopes here must be flat,
// ordered and unambiguous. The original argument/input string stays opaque.
func siwcMatchesCompletedCall(raw json.RawMessage, expected [32]byte) bool {
	const function = `,"type":"function_call"}`
	const custom = `,"type":"custom_tool_call"}`
	suffix, payload := function, "arguments"
	if !bytes.HasSuffix(raw, []byte(function)) {
		if !bytes.HasSuffix(raw, []byte(custom)) {
			return false
		}
		suffix, payload = custom, "input"
	}
	var haveID, haveName, havePayload, haveType bool
	var last string
	valid := true
	if !jsonview.Visit(borrowedJSONString(raw), func(key, value string, _ int) bool {
		if len(value) == 0 || key <= last || (value[0] != '"' && !(key == "namespace" && value == "null")) {
			valid = false
			return false
		}
		last = key
		switch key {
		case "call_id":
			haveID = len(value) > 2
		case "name":
			haveName = len(value) > 2
		case payload:
			havePayload = true
		case "type":
			haveType = true
		case "namespace":
		default:
			valid = false
		}
		return valid
	}) || !valid || !haveID || !haveName || !havePayload || !haveType {
		return false
	}
	cut := len(raw) - len(suffix)
	h := sha256.New()
	h.Write(raw[:cut])
	h.Write([]byte(`,"status":"completed"`))
	h.Write(raw[cut:])
	var digest [32]byte
	h.Sum(digest[:0])
	return digest == expected
}
