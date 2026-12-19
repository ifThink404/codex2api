package proxy

import (
	"encoding/json"

	"github.com/tidwall/gjson"
)

// SIWC accepts reasoning summaries and encrypted state, but rejects nonempty
// reasoning.content. Preserve supplied text in the same reasoning item rather
// than deleting it or changing it into a user/developer instruction.
func adaptSIWCReasoningEnvelope(kind string, item map[string]json.RawMessage, diag *siwcRequestAdaptation) (bool, error) {
	changed := false
	if kind == "reasoning" || kind == "additional_tools" {
		if _, exists := item["status"]; exists {
			delete(item, "status")
			diag.removedField("input." + kind + ".status")
			changed = true
		}
	}
	if kind != "reasoning" {
		return changed, nil
	}
	if gjson.ParseBytes(item["summary"]).Type == gjson.Null {
		item["summary"] = json.RawMessage(`[]`)
		diag.ReasoningSummariesInitialized++
		changed = true
	}
	content := gjson.ParseBytes(item["content"])
	if !content.IsArray() || len(content.Array()) == 0 {
		return changed, nil
	}
	var summary []json.RawMessage
	if json.Unmarshal(item["summary"], &summary) != nil {
		return false, ErrBadRequest("reasoning.summary must be an array")
	}
	for _, part := range content.Array() {
		var fields map[string]json.RawMessage
		if json.Unmarshal([]byte(part.Raw), &fields) != nil || len(fields) != 2 || part.Get("type").String() != "reasoning_text" || part.Get("text").Type != gjson.String {
			return false, ErrBadRequest("Unsupported reasoning.content item; provide reasoning_text with text, or preserve encrypted_content and summary")
		}
		fields["type"] = json.RawMessage(`"summary_text"`)
		encoded, _ := json.Marshal(fields)
		summary = append(summary, encoded)
		diag.ReasoningContentPromoted++
	}
	item["summary"], _ = json.Marshal(summary)
	delete(item, "content")
	return true, nil
}
