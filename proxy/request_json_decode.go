package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"
)

// The caller owns the complete request already. json.Decoder buffers another
// complete value and repeatedly grows that buffer. Validate once, then walk
// containers once and allocate only their decoded values. Numbers retain
// UseNumber's exact spelling; uncommon string encodings use encoding/json.
func decodeResponsesObjectView(raw []byte) (map[string]any, bool) {
	// Validate before trimming: Unicode whitespace and vertical tabs outside
	// a JSON value are invalid, even though bytes.TrimSpace would accept them.
	if !validRequestJSON(raw) {
		return nil, false
	}
	return decodeValidatedResponsesObject(raw)
}

// The caller has already checked the complete, identical byte slice.
func decodeValidatedResponsesObject(raw []byte) (map[string]any, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil, false
	}
	value, _ := decodeValidatedRequestValue(raw, 0, 0)
	return value.(map[string]any), true
}

func decodeSmallResponsesObject(raw []byte) (map[string]any, bool) {
	var object map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&object) != nil || object == nil {
		return nil, false
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return nil, false
	}
	return object, true
}

func decodeValidatedRequestValue(raw []byte, start, depth int) (any, int) {
	// Bound repeated container boundary walks on adversarial/deep schemas.
	// The standard decoder handles the rare deep subtree with identical types.
	if depth >= 16 {
		end := responseValueEnd(raw, start)
		var value any
		decoder := json.NewDecoder(bytes.NewReader(raw[start:end]))
		decoder.UseNumber()
		_ = decoder.Decode(&value)
		return value, end
	}
	switch raw[start] {
	case '{':
		object := make(map[string]any)
		i := responseSkipSpace(raw, start+1)
		for raw[i] != '}' {
			end := responseValueEnd(raw, i)
			key := decodeValidatedRequestString(raw[i:end])
			i = responseSkipSpace(raw, responseSkipSpace(raw, end)+1)
			object[key], i = decodeValidatedRequestValue(raw, i, depth+1)
			i = responseSkipSpace(raw, i)
			if raw[i] == ',' {
				i = responseSkipSpace(raw, i+1)
			}
		}
		return object, i + 1
	case '[':
		items := make([]any, 0)
		i := responseSkipSpace(raw, start+1)
		for raw[i] != ']' {
			value, end := decodeValidatedRequestValue(raw, i, depth+1)
			items = append(items, value)
			i = responseSkipSpace(raw, end)
			if raw[i] == ',' {
				i = responseSkipSpace(raw, i+1)
			}
		}
		return items, i + 1
	case '"':
		end := responseValueEnd(raw, start)
		return decodeValidatedRequestString(raw[start:end]), end
	case 't':
		return true, start + 4
	case 'f':
		return false, start + 5
	case 'n':
		return nil, start + 4
	default:
		end := responseValueEnd(raw, start)
		return json.Number(string(raw[start:end])), end
	}
}

// raw is a validated JSON string. Common text/base64 and JSON's single-byte
// escapes need no second validation pass. Keep the standard decoder for UTF-16
// escapes and invalid UTF-8 so replacement-rune semantics stay identical.
func decodeValidatedRequestString(raw []byte) string {
	text := raw[1 : len(raw)-1]
	if !utf8.Valid(text) {
		var value string
		_ = json.Unmarshal(raw, &value)
		return value
	}
	next := bytes.IndexByte(text, '\\')
	if next < 0 {
		return string(text)
	}
	var out strings.Builder
	out.Grow(len(text))
	for next >= 0 {
		out.Write(text[:next])
		c := text[next+1]
		consumed := 2
		switch c {
		case 'u':
			// Marshal's HTML escapes are common throughout tool output. Keep
			// surrogate pairs and other uncommon encodings on the stdlib path.
			switch string(text[next+2 : next+6]) {
			case "003c", "003C":
				c = '<'
			case "003e", "003E":
				c = '>'
			case "0026":
				c = '&'
			default:
				var value string
				_ = json.Unmarshal(raw, &value)
				return value
			}
			consumed = 6
		case 'b':
			c = '\b'
		case 'f':
			c = '\f'
		case 'n':
			c = '\n'
		case 'r':
			c = '\r'
		case 't':
			c = '\t'
		}
		out.WriteByte(c)
		text = text[next+consumed:]
		next = bytes.IndexByte(text, '\\')
	}
	out.Write(text)
	return out.String()
}
