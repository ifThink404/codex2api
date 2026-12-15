package proxy

import (
	"bytes"
	"encoding/json"

	"github.com/codex2api/internal/jsonview"
	"github.com/tidwall/gjson"
)

// Bytes count the encoded content-part JSON, not decoded files or remote URL
// contents. Only these fixed-size counters survive the synchronous scan.
type siwcAttachmentCounts struct {
	Files          int   `json:"files"`
	Images         int   `json:"images"`
	FileJSONBytes  int64 `json:"file_json_bytes"`
	ImageJSONBytes int64 `json:"image_json_bytes"`
}

type siwcAttachmentDiagnostic struct {
	FullHistoryKnown bool                  `json:"full_history_known"`
	Full             *siwcAttachmentCounts `json:"full,omitempty"`
	Sent             siwcAttachmentCounts  `json:"sent"`
	Reused           *siwcAttachmentCounts `json:"reused,omitempty"`
}

func (c *siwcAttachmentCounts) add(other siwcAttachmentCounts) {
	c.Files += other.Files
	c.Images += other.Images
	c.FileJSONBytes += other.FileJSONBytes
	c.ImageJSONBytes += other.ImageJSONBytes
}

func siwcAttachmentTransfer(input []json.RawMessage, skipped int, fullKnown bool, prepared ...bool) *siwcAttachmentDiagnostic {
	d := &siwcAttachmentDiagnostic{FullHistoryKnown: fullKnown}
	var full, reused siwcAttachmentCounts
	usePrepared := len(prepared) == 0 || prepared[0]
	for i, item := range input {
		var counts siwcAttachmentCounts
		if usePrepared {
			counts = siwcCountItemAttachments(item, true)
		} else {
			counts = siwcCountValidatedAttachmentsByPath(item)
		}
		full.add(counts)
		if fullKnown && i < skipped {
			reused.add(counts)
		} else {
			d.Sent.add(counts)
		}
	}
	if fullKnown {
		d.Full, d.Reused = &full, &reused
	}
	return d
}

func siwcFullAttachmentReplay(d *siwcAttachmentDiagnostic, input []json.RawMessage, prepared ...bool) *siwcAttachmentDiagnostic {
	if d == nil || !d.FullHistoryKnown || d.Full == nil {
		return siwcAttachmentTransfer(input, 0, true, prepared...)
	}
	full := *d.Full
	return &siwcAttachmentDiagnostic{FullHistoryKnown: true, Full: &full, Sent: full, Reused: &siwcAttachmentCounts{}}
}

// The executor supplies validated replay items. Standalone diagnostics can
// inspect partial JSON and use gjson's original best-effort behavior.
func siwcCountItemAttachments(raw []byte, validated ...bool) (out siwcAttachmentCounts) {
	// Only a content/output array can contain countable parts. Even a
	// partial array needs a literal '['. Avoid validating and unquoting
	// a large plain string when no such container can be present.
	if len(raw) >= 512 && bytes.IndexByte(raw, '[') < 0 {
		return out
	}
	checked := len(validated) != 0 && validated[0]
	item := gjson.Parse(borrowedJSONString(raw))
	var kind string
	if checked {
		kind = gjson.Parse(borrowedJSONString(validatedJSONMember(raw, "type"))).Str
	} else {
		kind = item.Get("type").Str
	}
	var key string
	switch kind {
	case "", "message":
		key = "content"
	case "function_call_output", "custom_tool_call_output":
		key = "output"
	default:
		return out
	}
	var parts gjson.Result
	// A partial array can contain readable attachment items even when gjson's
	// output.# path has no result. Only skip unquoting a large standalone
	// output after validating it. Executor items already carry that proof.
	if checked || (key == "output" && len(raw) >= 512 && json.Valid(raw)) {
		value := validatedJSONMember(raw, key)
		if len(value) == 0 || value[0] != '[' {
			return out
		}
		parts = gjson.Parse(borrowedJSONString(value))
		if len(value) >= 512 {
			if ok := jsonview.Visit(parts.Raw, func(_, raw string, _ int) bool {
				out.addPart(jsonview.Field(gjson.Parse(raw), "type").Str, len(raw))
				return true
			}); ok {
				return out
			}
		}
	} else {
		parts = item.Get(key)
	}
	return siwcCountAttachmentParts(parts)
}

// The original executor lookup is retained for control sessions. Only complete
// validated replay items enter here; partial diagnostic inputs use the checked
// standalone fallback above.
func siwcCountValidatedAttachmentsByPath(raw []byte) siwcAttachmentCounts {
	item := gjson.Parse(borrowedJSONString(raw))
	switch item.Get("type").Str {
	case "", "message":
		return siwcCountAttachmentParts(item.Get("content"))
	case "function_call_output", "custom_tool_call_output":
		if len(raw) < 512 || item.Get("output.#").Exists() {
			return siwcCountAttachmentParts(item.Get("output"))
		}
	}
	return siwcAttachmentCounts{}
}

func siwcCountAttachmentParts(parts gjson.Result) (out siwcAttachmentCounts) {
	if !parts.IsArray() {
		return out
	}
	parts.ForEach(func(_, part gjson.Result) bool {
		out.addPart(part.Get("type").Str, len(part.Raw))
		return true
	})
	return out
}
func (out *siwcAttachmentCounts) addPart(kind string, size int) {
	switch kind {
	case "input_file":
		out.Files++
		out.FileJSONBytes += int64(size)
	case "input_image":
		out.Images++
		out.ImageJSONBytes += int64(size)
	}
}
