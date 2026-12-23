package proxy

import (
	"bytes"

	"github.com/codex2api/internal/jsonview"
	"github.com/tidwall/gjson"
)

// A range always comes from a validated, immutable document. Offsets are
// relative to the original body, never to an intermediate serialization.
type requestJSONEdit struct {
	start, end int
	value      []byte
}

// Apply disjoint edits in source order with a single destination allocation.
// Identity mapping callbacks have already run and must not be repeated.
func applyRequestJSONEdits(body []byte, edits []requestJSONEdit) []byte {
	if len(edits) == 0 {
		return body
	}
	size := len(body)
	for _, e := range edits {
		size += len(e.value) - (e.end - e.start)
	}
	out := make([]byte, 0, size)
	last := 0
	for _, e := range edits {
		out = append(out, body[last:e.start]...)
		out = append(out, e.value...)
		last = e.end
	}
	return append(out, body[last:]...)
}

// Obtain one unambiguous, direct member. Reject malformed JSON, an unexpected
// top-level shape and duplicate spellings (including Unicode escapes) before
// making any edit. Other shapes keep the original path-based implementation.
func largeRequestField(body []byte, name string) (int, []byte) {
	if !reuseLargeRequestScans || len(body) < responseProjectionMinBytes || !validRequestJSON(body) {
		return 0, nil
	}
	raw := bytes.TrimLeft(body, " \t\r\n")
	if len(raw) == 0 || raw[0] != '{' {
		return 0, nil
	}
	start := 0
	var field []byte
	ok := jsonview.Visit(borrowedJSONString(raw), func(key, value string, at int) bool {
		if key != name {
			return true
		}
		if field != nil {
			field = nil
			return false
		}
		start = len(body) - len(raw) + at
		field = body[start : start+len(value) : start+len(value)]
		return true
	})
	if !ok || field == nil {
		return 0, nil
	}
	return start, field
}

// Keep the existing path-based normalization rules, but apply them to a
// small object and copy the rest of the envelope at most once. The staged
// object is only for client_metadata reads/writes. Model, effort and history
// are always read from the full request.
type codexMetadataEdit struct {
	source     []byte
	start, end int
	tried      bool
}

func (e *codexMetadataEdit) stage(body []byte, metadata gjson.Result) []byte {
	if e.tried || len(body) < responseProjectionMinBytes || !reuseLargeRequestScans {
		return body
	}
	e.tried = true
	if !metadata.IsObject() || len(metadata.Raw) > 64<<10 || len(metadata.Raw) >= len(body)/2 {
		return body
	}
	at, raw := largeRequestField(body, "client_metadata")
	if len(raw) == 0 || string(raw) != metadata.Raw {
		return body
	}
	e.source, e.start, e.end = body, at, at+len(raw)
	const prefix = `{"client_metadata":`
	out := make([]byte, 0, len(prefix)+len(raw)+1)
	out = append(out, prefix...)
	out = append(out, raw...)
	return append(out, '}')
}

func (e *codexMetadataEdit) finish(body []byte) []byte {
	if e.source == nil || len(body) == 0 {
		return body
	}
	result := gjson.Get(borrowedJSONString(body), "client_metadata")
	if result.Raw == string(e.source[e.start:e.end]) {
		return e.source
	}
	value := body[result.Index : result.Index+len(result.Raw)]
	return applyRequestJSONEdits(e.source, []requestJSONEdit{{start: e.start, end: e.end, value: value}})
}
