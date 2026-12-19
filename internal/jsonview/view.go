// Package jsonview reads direct fields and array elements of complete JSON.
// Field and array readers require validated input. Valid and Validate perform
// syntax checks. Views have the same lifetime as the source string.
package jsonview

import (
	"strings"
	"unsafe"

	"github.com/tidwall/gjson"
)

func space(s string, i int) int {
	for i < len(s) && s[i] <= ' ' {
		i++
	}
	return i
}

// QuoteEnd finds the end of the string starting at i, or -1 for an
// unterminated string. This is a boundary finder, not a string validator.
func QuoteEnd(s string, i int) int {
	lastEscaped := -256
	for i++; i < len(s); {
		n := strings.IndexByte(s[i:], '"')
		if n < 0 {
			break
		}
		i += n
		j := i - 1
		for j >= 0 && s[j] == '\\' {
			j--
		}
		if (i-1-j)&1 == 0 {
			return i + 1
		}
		if denseQuoteScanAvailable && i-lastEscaped <= 128 && len(s)-i > 256 {
			next, closed := scanDenseJSONQuotes(s, i+1)
			if closed {
				return next
			}
			i, lastEscaped = next, -256
			continue
		}
		lastEscaped = i
		i++
	}
	return -1
}

func valueEnd(s string, i int) int {
	switch s[i] {
	case '"':
		return QuoteEnd(s, i)
	case '{', '[':
		depth := 1
		for i++; i < len(s); i++ {
			switch s[i] {
			case '"':
				end := QuoteEnd(s, i)
				if end < 0 {
					return -1
				}
				i = end - 1
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1
				}
			}
		}
		return -1
	default:
		for i < len(s) && s[i] > ' ' && s[i] != ',' && s[i] != ']' && s[i] != '}' {
			i++
		}
		return i
	}
}

// Visit visits object fields (including duplicates) or array elements in
// source order. A false callback stops iteration. A false return indicates
// missing boundaries, not a full syntax check. No value is decoded here.
func Visit(s string, visit func(key, raw string, start int) bool) bool {
	i := space(s, 0)
	if i == len(s) || s[i] != '{' && s[i] != '[' {
		return false
	}
	object := s[i] == '{'
	close := byte(']')
	if object {
		close = '}'
	}
	for i = space(s, i+1); i < len(s); {
		if s[i] == close {
			return true
		}
		key := ""
		if object {
			if s[i] != '"' {
				return false
			}
			end := QuoteEnd(s, i)
			if end < 0 {
				return false
			}
			key = s[i+1 : end-1]
			if strings.IndexByte(key, '\\') >= 0 {
				key = gjson.Parse(s[i:end]).Str
			}
			i = space(s, end)
			if i == len(s) || s[i] != ':' {
				return false
			}
			i = space(s, i+1)
			if i == len(s) {
				return false
			}
		}
		end := valueEnd(s, i)
		if end <= i {
			return false
		}
		if !visit(key, s[i:end], i) {
			return true
		}
		i = space(s, end)
		if i == len(s) {
			return false
		}
		if s[i] == close {
			return true
		}
		if s[i] != ',' {
			return false
		}
		i = space(s, i+1)
	}
	return false
}

// Parse receives one exact value without surrounding whitespace.
func Parse(raw string) gjson.Result {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		text := raw[1 : len(raw)-1]
		if next := strings.IndexByte(text, '\\'); next < 0 {
			return gjson.Result{Type: gjson.String, Raw: raw, Str: text}
		} else if len(text) >= 512 {
			if str, ok := decodeEscaped(text, next); ok {
				return gjson.Result{Type: gjson.String, Raw: raw, Str: str}
			}
		}
	}
	return gjson.Parse(raw)
}

// Field has gjson's first-key semantics. Only direct, literal schema field
// names are supported. Keep paths, projections and small values on gjson.
func Field(obj gjson.Result, name string) gjson.Result {
	if !obj.IsObject() || len(obj.Raw) < 512 || strings.IndexByte(name, '.') >= 0 {
		return obj.Get(name)
	}
	result := gjson.Result{Index: obj.Index}
	ok := Visit(obj.Raw, func(key, raw string, start int) bool {
		if key != name {
			return true
		}
		result = Parse(raw)
		result.Index = obj.Index + start
		return false
	})
	if !ok {
		return obj.Get(name)
	}
	return result
}

// Array mirrors Result.Array, retaining the source offsets for each item.
func Array(a gjson.Result) []gjson.Result {
	if len(a.Raw) < 512 || !a.IsArray() || a.Indexes != nil {
		return a.Array()
	}
	var items []gjson.Result
	if !Visit(a.Raw, func(_ string, raw string, start int) bool {
		v := Parse(raw)
		v.Index = a.Index + start
		items = append(items, v)
		return true
	}) {
		return a.Array()
	}
	return items
}

// Pick reads the first occurrence of each literal name in one traversal,
// retaining the caller's order, regardless of the order on the wire.
func Pick(obj gjson.Result, dst []gjson.Result, names ...string) {
	clear(dst)
	if len(obj.Raw) >= 512 && obj.IsObject() && Visit(obj.Raw, func(key, value string, offset int) bool {
		for i, name := range names {
			if name == key && !dst[i].Exists() {
				dst[i] = Parse(value)
				dst[i].Index = obj.Index + offset
			}
		}
		return true
	}) {
		return
	}
	for i, k := range names {
		dst[i] = obj.Get(k)
	}
}

// Borrow returns a read-only string for synchronous field extraction. The
// source must be immutable during the scan. Clone any retained values before
// returning from the owning call, including substrings and nested results.
func Borrow(raw []byte) string { return unsafe.String(unsafe.SliceData(raw), len(raw)) }

// HasField skips decoding an otherwise unused string or binary payload.
func HasField(obj gjson.Result, name string) bool {
	if len(obj.Raw) < 512 || !obj.IsObject() {
		return obj.Get(name).Exists()
	}
	found := false
	if !Visit(obj.Raw, func(k, _ string, _ int) bool { found = k == name; return !found }) {
		return obj.Get(name).Exists()
	}
	return found
}
