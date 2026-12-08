package proxy

import (
	"bytes"
	"encoding/json"
	"sort"
)

// Unchanged JSON may still contain layout newlines. Keep the single-line data
// contract of the HTTP/SSE adapters without rebuilding ordinary compact events.
func compactResponseJSONLines(raw []byte) []byte {
	if bytes.IndexByte(raw, '\n') < 0 && bytes.IndexByte(raw, '\r') < 0 {
		return raw
	}
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil {
		return raw
	}
	return compact.Bytes()
}

// These helpers only accept an already validated JSON container. Values borrow
// the input until the synchronous response projection finishes; no view is
// cached or mutated. Unlike unmarshalling RawMessage at every level, they do
// not copy each enclosing output/history payload again.
func responseObjectView(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	return standardResponseParser.object(raw)
}

func (parser responseJSONParser) object(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	object := make(map[string]json.RawMessage)
	duplicates := false
	for i := responseSkipSpace(raw, 0) + 1; ; {
		i = responseSkipSpace(raw, i)
		if raw[i] == '}' {
			break
		}
		end := parser.valueEnd(raw, i)
		var name string
		// Keep encoding/json's exact key decoding and last-key-wins behavior,
		// including escaped duplicates, invalid UTF-8 and unpaired surrogates.
		_ = json.Unmarshal(raw[i:end], &name)
		i = responseSkipSpace(raw, end) + 1 // colon
		i = responseSkipSpace(raw, i)
		end = parser.valueEnd(raw, i)
		if _, exists := object[name]; exists {
			duplicates = true
		}
		object[name] = raw[i:end]
		i = responseSkipSpace(raw, end)
		if raw[i] == ',' {
			i++
		}
	}
	return object, duplicates
}

func responseArrayView(raw json.RawMessage) []json.RawMessage {
	return standardResponseParser.array(raw)
}

func (parser responseJSONParser) array(raw json.RawMessage) []json.RawMessage {
	items := make([]json.RawMessage, 0)
	for i := responseSkipSpace(raw, 0) + 1; ; {
		i = responseSkipSpace(raw, i)
		if raw[i] == ']' {
			break
		}
		end := parser.valueEnd(raw, i)
		items = append(items, raw[i:end])
		i = responseSkipSpace(raw, end)
		if raw[i] == ',' {
			i++
		}
	}
	return items
}

func responseSkipSpace(raw []byte, i int) int {
	for i < len(raw) && raw[i] <= ' ' {
		i++
	}
	return i
}

func responseJSONKind(raw []byte) byte {
	index := responseSkipSpace(raw, 0)
	if index == len(raw) {
		return 0
	}
	return raw[index]
}

// Find a value boundary in valid JSON, without decoding or copying its text.
// This is not a validator: callers validate the entire envelope before using
// views, and validate JSON embedded in strings separately before descending.
func responseValueEnd(raw []byte, i int) int {
	return standardResponseParser.valueEnd(raw, i)
}

func (parser responseJSONParser) valueEnd(raw []byte, i int) int {
	switch raw[i] {
	case '"':
		// Most bytes in a long history are opaque text. IndexByte skips them
		// with the runtime's vectorized search instead of a Go loop per byte.
		lastEscaped := -256
		for i++; i < len(raw); {
			next := bytes.IndexByte(raw[i:], '"')
			if next < 0 {
				return len(raw)
			}
			i += next
			slashes := 0
			for j := i - 1; j >= 0 && raw[j] == '\\'; j-- {
				slashes++
			}
			if slashes%2 == 0 {
				return i + 1
			}
			if parser && denseQuoteScanAvailable && i-lastEscaped <= 128 && len(raw)-i > 256 {
				next, closed := scanDenseJSONQuotes(raw, i+1)
				if closed {
					return next
				}
				i, lastEscaped = next, -256
				continue
			}
			lastEscaped = i
			i++
		}
	case '{', '[':
		depth := 0
		for ; i < len(raw); i++ {
			switch raw[i] {
			case '"':
				i = parser.valueEnd(raw, i) - 1
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1
				}
			}
		}
	default:
		for ; i < len(raw); i++ {
			if raw[i] <= ' ' || raw[i] == ',' || raw[i] == '}' || raw[i] == ']' {
				return i
			}
		}
	}
	return i
}

// Only validated source slices or JSON produced by the projection helpers may
// be passed here. Appending those values avoids revalidating and compacting a
// large opaque text/tool payload once for each of its parent containers.
func marshalResponseObject(object map[string]json.RawMessage) json.RawMessage {
	keys := make([]string, 0, len(object))
	size := 2
	for key, value := range object {
		keys = append(keys, key)
		size += len(key) + len(value) + 4
	}
	sort.Strings(keys)
	out := make([]byte, 0, size)
	out = append(out, '{')
	for i, key := range keys {
		if i > 0 {
			out = append(out, ',')
		}
		name, _ := json.Marshal(key)
		out = append(out, name...)
		out = append(out, ':')
		out = appendResponseValue(out, object[key])
	}
	return append(out, '}')
}

func marshalResponseArray(items []json.RawMessage) json.RawMessage {
	size := 2 + len(items)
	for _, item := range items {
		size += len(item)
	}
	out := make([]byte, 0, size)
	out = append(out, '[')
	for i, item := range items {
		if i > 0 {
			out = append(out, ',')
		}
		out = appendResponseValue(out, item)
	}
	return append(out, ']')
}

func appendResponseValue(out []byte, value json.RawMessage) []byte {
	if value == nil {
		return append(out, "null"...)
	}
	return append(out, value...)
}
