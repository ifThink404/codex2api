package proxy

import (
	"bytes"

	"github.com/codex2api/internal/jsonview"
	"github.com/tidwall/gjson"
)

// Only for synchronous inspection of immutable bytes. No returned substring
// may be retained in request state, diagnostics or caches.
func borrowedJSONString(raw []byte) string {
	return jsonview.Borrow(raw)
}

// Read a direct member of an already validated JSON value. Like gjson, this
// returns the first occurrence of a duplicate key. Values borrow the input;
// callers must not mutate or retain them past the owning buffer's lifetime.
// Unlike parsing a Result, looking up a string value does not unquote its body.
func validatedJSONMember(raw []byte, name string) []byte {
	i := responseSkipSpace(raw, 0)
	if i == len(raw) || raw[i] != '{' {
		return nil
	}
	for i++; ; {
		i = responseSkipSpace(raw, i)
		if raw[i] == '}' {
			return nil
		}
		end := responseValueEnd(raw, i)
		key := raw[i+1 : end-1]
		matches := string(key) == name
		if !matches && bytes.IndexByte(key, '\\') >= 0 {
			matches = gjson.ParseBytes(raw[i:end]).Str == name
		}
		i = responseSkipSpace(raw, end) + 1 // colon
		i = responseSkipSpace(raw, i)
		end = responseValueEnd(raw, i)
		if matches {
			return raw[i:end]
		}
		i = responseSkipSpace(raw, end)
		if raw[i] == ',' {
			i++
		}
	}
}
