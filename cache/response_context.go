package cache

import (
	"bytes"
	"encoding/json"
	"fmt"
	"unicode/utf8"

	"github.com/codex2api/internal/jsonview"
)

const responseContextJSONWireExpansion = int64(6)

// NormalizeResponseContextItems keeps JSON structure, ordering, whitespace,
// and number spelling intact while canonicalizing string escapes that
// encoding/json expands for HTML/JSONP safety. The normalized byte form is the
// logical representation used by both local admission and Redis hydration.
func NormalizeResponseContextItems(items []json.RawMessage) ([]json.RawMessage, error) {
	var normalized []json.RawMessage
	for index, item := range items {
		normalizedItem, changed, err := normalizeResponseContextItem(item)
		if err != nil {
			return nil, fmt.Errorf("response context item %d: %w", index, err)
		}
		if changed && normalized == nil {
			normalized = append([]json.RawMessage(nil), items...)
		}
		if normalized != nil {
			normalized[index] = normalizedItem
		}
	}
	if normalized == nil {
		return items, nil
	}
	return normalized, nil
}

func normalizeResponseContextItem(item json.RawMessage) (json.RawMessage, bool, error) {
	if !jsonview.Valid(item) {
		return nil, false, fmt.Errorf("invalid JSON")
	}
	if !responseContextItemNeedsStringNormalization(item) {
		return item, false, nil
	}
	if utf8.Valid(item) {
		if normalized, changed, supported := normalizeResponseContextEscapes(item); supported {
			return normalized, changed, nil
		}
	}

	var output bytes.Buffer
	last := 0
	changed := false
	for index := 0; index < len(item); {
		if item[index] != '"' {
			index++
			continue
		}
		end, err := responseContextJSONStringEnd(item, index)
		if err != nil {
			return nil, false, err
		}
		encoded, err := normalizeResponseContextJSONString(item[index:end])
		if err != nil {
			return nil, false, err
		}
		if !bytes.Equal(encoded, item[index:end]) {
			if !changed {
				output.Grow(len(item))
				output.Write(item[:index])
				changed = true
			} else {
				output.Write(item[last:index])
			}
			output.Write(encoded)
			last = end
		}
		index = end
	}
	if !changed {
		return item, false, nil
	}
	output.Write(item[last:])
	return json.RawMessage(output.Bytes()), true, nil
}

// For validated JSON, every backslash is inside a string. Handle the common
// encoding/json HTML/JSONP escapes directly in one output buffer instead of
// finding/decoding/copying every historical string separately. Other Unicode
// escapes and invalid UTF-8 retain the existing per-string canonicalization.
func normalizeResponseContextEscapes(item []byte) (json.RawMessage, bool, bool) {
	var out []byte
	last := 0
	for i := 0; i < len(item); {
		next := bytes.IndexByte(item[i:], '\\')
		if next < 0 {
			break
		}
		i += next
		end := i + 2
		var replacement string
		switch item[i+1] {
		case '/':
			replacement = "/"
		case 'u':
			end = i + 6
			switch string(item[i+2 : end]) {
			case "003c", "003C":
				replacement = "<"
			case "003e", "003E":
				replacement = ">"
			case "0026":
				replacement = "&"
			case "2028":
				replacement = "\u2028"
			case "2029":
				replacement = "\u2029"
			default:
				return nil, false, false
			}
		}
		if replacement != "" {
			if out == nil {
				out = make([]byte, 0, len(item))
			}
			out = append(out, item[last:i]...)
			out = append(out, replacement...)
			last = end
		}
		i = end // An escaped backslash must not begin a Unicode escape.
	}
	if out == nil {
		return item, false, true
	}
	return append(out, item[last:]...), true, true
}

// The common case is already normalized, or only contains encoding/json's
// HTML/JSONP escapes. Transform those in the encoded string directly. Other
// Unicode escapes and invalid UTF-8 retain encoding/json's canonical behavior.
// raw is one complete string from JSON validated by the caller.
func normalizeResponseContextJSONString(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return normalizeResponseContextJSONStringFallback(raw)
	}
	var out []byte
	last := 0
	for i := 1; i < len(raw)-1; {
		next := bytes.IndexByte(raw[i:len(raw)-1], '\\')
		if next < 0 {
			break
		}
		i += next
		end := i + 2
		var replacement string
		switch raw[i+1] {
		case '/':
			replacement = "/"
		case 'u':
			end = i + 6
			switch string(raw[i+2 : end]) {
			case "003c", "003C":
				replacement = "<"
			case "003e", "003E":
				replacement = ">"
			case "0026":
				replacement = "&"
			case "2028":
				replacement = "\u2028"
			case "2029":
				replacement = "\u2029"
			default:
				return normalizeResponseContextJSONStringFallback(raw)
			}
		}
		if replacement != "" {
			if out == nil {
				out = make([]byte, 0, len(raw))
			}
			out = append(out, raw[last:i]...)
			out = append(out, replacement...)
			last = end
		}
		i = end // an escaped backslash must not start a Unicode escape
	}
	if out == nil {
		return raw, nil
	}
	return append(out, raw[last:]...), nil
}

func normalizeResponseContextJSONStringFallback(raw []byte) ([]byte, error) {
	var decoded string
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, err
	}
	return encodeResponseContextJSONString(decoded)
}

func responseContextItemNeedsStringNormalization(item []byte) bool {
	// IndexByte can skip large plain histories a vector at a time. Avoid
	// searching both line separators or both escapes if their lead byte
	// isn't present. Preserve even the legacy literal backslash-U check.
	if bytes.IndexByte(item, '<') >= 0 || bytes.IndexByte(item, '>') >= 0 || bytes.IndexByte(item, '&') >= 0 {
		return true
	}
	if bytes.IndexByte(item, 0xe2) >= 0 && (bytes.Contains(item, []byte("\u2028")) || bytes.Contains(item, []byte("\u2029"))) {
		return true
	}
	return bytes.IndexByte(item, '\\') >= 0 && (bytes.Contains(item, []byte(`\u`)) || bytes.Contains(item, []byte(`\U`)))
}

func responseContextJSONStringEnd(item []byte, start int) (int, error) {
	escaped := false
	for index := start + 1; index < len(item); index++ {
		switch {
		case escaped:
			escaped = false
		case item[index] == '\\':
			escaped = true
		case item[index] == '"':
			return index + 1, nil
		}
	}
	return 0, fmt.Errorf("unterminated JSON string")
}

func encodeResponseContextJSONString(value string) ([]byte, error) {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	encoded := bytes.TrimSuffix(output.Bytes(), []byte{'\n'})
	return restoreResponseContextJSONPSeparatorEscapes(encoded), nil
}

func restoreResponseContextJSONPSeparatorEscapes(encoded []byte) []byte {
	var restored []byte
	last := 0
	for index := 0; index+len(`\u2028`) <= len(encoded); index++ {
		if encoded[index] != '\\' || encoded[index+1] != 'u' ||
			(!bytes.Equal(encoded[index+2:index+6], []byte("2028")) &&
				!bytes.Equal(encoded[index+2:index+6], []byte("2029"))) {
			continue
		}

		precedingBackslashes := 0
		for previous := index - 1; previous >= 0 && encoded[previous] == '\\'; previous-- {
			precedingBackslashes++
		}
		if precedingBackslashes%2 != 0 {
			continue
		}

		if restored == nil {
			restored = make([]byte, 0, len(encoded))
		}
		restored = append(restored, encoded[last:index]...)
		if encoded[index+5] == '8' {
			restored = append(restored, "\u2028"...)
		} else {
			restored = append(restored, "\u2029"...)
		}
		last = index + len(`\u2028`)
		index = last - 1
	}
	if restored == nil {
		return encoded
	}
	return append(restored, encoded[last:]...)
}

// ResponseContextWireLimit returns a proven upper bound for encoding/json's
// Redis record representation of at most maxItems normalized raw items whose
// total logical bytes do not exceed maxLogicalBytes. A literal '<', '>', or
// '&' is the worst case: one logical byte becomes a six-byte \u00xx escape.
func ResponseContextWireLimit(maxLogicalBytes int64, maxItems int) int64 {
	if maxLogicalBytes < 0 {
		maxLogicalBytes = 0
	}
	if maxItems < 1 {
		maxItems = 1
	}
	const wrapperBytes = int64(len(`{"items":[`) + len(`]}`))
	overhead := wrapperBytes + int64(maxItems-1)
	maxInt64 := int64(^uint64(0) >> 1)
	if maxLogicalBytes > (maxInt64-overhead)/responseContextJSONWireExpansion {
		return maxInt64
	}
	return maxLogicalBytes*responseContextJSONWireExpansion + overhead
}
