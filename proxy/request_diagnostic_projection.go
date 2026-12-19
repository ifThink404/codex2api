package proxy

import (
	"bytes"
	"encoding/json"
	"unicode/utf8"

	"github.com/tidwall/gjson"
)

// Routine outbound collectors need only these top-level controls. Project
// once before their independent validation/lookups so they never repeatedly
// scan or copy a multi-megabyte input. The result is diagnostic-only; the wire
// request and the original JSONBytes count must always use the original body.
func outboundDiagnosticProjection(body []byte) []byte {
	if len(body) < 32<<10 || !utf8.Valid(body) || !validGJSONEnvelope(body) {
		return body
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return body
	}
	fields, duplicates := responseObjectView(trimmed)
	if duplicates {
		return body // Preserve gjson's first occurrence, including escaped keys.
	}
	projected := make(map[string]json.RawMessage, 9)
	bytesKept := 0
	for _, key := range [...]string{"client_metadata", "stream", "metadata", "context_management", "prompt_cache_key", "previous_response_id", "access_programs", "reasoning", "reasoning_effort"} {
		if value, exists := fields[key]; exists {
			bytesKept += len(key) + len(value) + 4
			if bytesKept > 64<<10 {
				return body // Do not add a large metadata copy to exceptional inputs.
			}
			projected[key] = value
		}
	}
	return marshalResponseObject(projected)
}

// Project a validated Responses request for synchronous diagnostics only.
// Never forward this projection upstream or use it as retained conversation
// history. The original buffer remains immutable, and JSONBytes uses its size.
// Diagnostics inspect envelopes and declarations, not opaque tool results.
func requestDiagnosticProjection(body []byte) []byte {
	if len(body) < 32<<10 || !utf8.Valid(body) {
		return body
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return body
	}
	root, duplicates := responseObjectView(trimmed)
	// gjson reads the first duplicate key, while map views keep the last.
	// Retain the existing diagnostic semantics for ambiguous envelopes.
	if duplicates {
		return body
	}
	input := root["input"]
	if len(input) == 0 || input[0] != '[' {
		return body
	}
	items := responseArrayView(input)
	changed := false
	for i, raw := range items {
		if len(raw) < 256 || raw[0] != '{' {
			continue
		}
		item, duplicates := responseObjectView(raw)
		if duplicates {
			continue
		}
		modified := false
		remove := func(key string) {
			if _, exists := item[key]; exists {
				delete(item, key)
				modified = true
			}
		}
		// Summary-prefix diagnostics read developer content. Other content,
		// function arguments and custom-tool input are not diagnostic fields.
		if gjson.ParseBytes(item["role"]).String() != "developer" {
			remove("content")
		}
		remove("arguments")
		remove("input")
		if output, exists := item["output"]; exists {
			// The only inspected output is this exact short placeholder. Its
			// longest JSON spelling uses six bytes per character (\u00xx).
			const placeholder = "[tool output was not recorded]"
			matches := false
			if len(output) <= len(placeholder)*6+2 {
				matches = gjson.ParseBytes(output).String() == placeholder
			}
			if !matches {
				remove("output")
			}
		}
		if modified {
			items[i] = marshalResponseObject(item)
			changed = true
		}
	}
	if !changed {
		return body
	}
	root["input"] = marshalResponseArray(items)
	return marshalResponseObject(root)
}
