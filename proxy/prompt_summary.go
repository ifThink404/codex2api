package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"strings"

	"github.com/tidwall/gjson"
)

// Codex can replace the previous window with a user message that includes
// the prior assistant summary. This only proves the cache namespace. Keep
// no text, response ID or other history across this boundary.
type localSummaryProof struct {
	digest [32]byte
	index  int // -1 until the first matching replay
}

const maxLocalSummaryBytes = 256 << 10

func completedSummary(output gjson.Result) (localSummaryProof, bool) {
	if !output.IsArray() || len(output.Raw) > maxLocalSummaryBytes {
		return localSummaryProof{}, false
	}
	var text string
	count := 0
	valid := true
	accept := func(item gjson.Result) bool {
		count++
		if item.Get("type").Str == "reasoning" {
			return true
		}
		if text != "" || item.Get("type").Str != "message" || item.Get("role").Str != "assistant" ||
			item.Get("content.#").Int() != 1 || item.Get("content.0.type").Str != "output_text" {
			return false
		}
		value := item.Get("content.0.text")
		text = value.Str
		return value.Type == gjson.String && strings.TrimSpace(text) != ""
	}
	output.ForEach(func(_, item gjson.Result) bool {
		valid = accept(item)
		return valid
	})
	if !valid || text == "" {
		return localSummaryProof{}, false
	}
	return localSummaryProof{digest: sha256.Sum256([]byte(text)), index: -1}, true
}

func (hint localSummaryProof) locate(input []json.RawMessage) (int, bool) {
	// HTTP may replay the complete window on every turn. Once located, only
	// accept the same text at the same position. Replays do not extend expiry.
	start, end := max(0, len(input)-32), len(input)
	if hint.index >= 0 {
		start, end = hint.index, min(hint.index+1, len(input))
	}
	// Codex appends its one-line summary preamble, a newline and the exact
	// assistant text. Only inspect a bounded number of direct user messages.
	// Attachments and tool payloads never supply continuation evidence.
	budget := maxLocalSummaryBytes
	for i := end - 1; i >= start; i-- {
		raw := input[i]
		if len(raw) > budget {
			continue
		}
		budget -= len(raw)
		item := gjson.Parse(borrowedJSONString(raw))
		if item.Get("role").Str != "user" || item.Get("type").Str != "message" ||
			item.Get("content.#").Int() != 1 || item.Get("content.0.type").Str != "input_text" {
			continue
		}
		text := item.Get("content.0.text").Str
		if header, summary, ok := strings.Cut(text, "\n"); ok && len(header) <= 1024 &&
			strings.HasPrefix(header, "Another language model started to solve this problem") &&
			sha256.Sum256([]byte(summary)) == hint.digest {
			return i, true
		}
	}
	return -1, false
}
