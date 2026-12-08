package proxy

import (
	"bytes"
	"strings"

	"github.com/tidwall/gjson"
)

// A conservative negative gate for optional input transformations. Project only
// direct type fields instead of copying the full input/history. Positive matches
// still go through each caller's original object/type checks before any change.
func responsesInputMayHaveType(body []byte, kinds ...string) bool {
	matches := func(value gjson.Result) bool {
		kind := strings.TrimSpace(value.String())
		for _, candidate := range kinds {
			if strings.EqualFold(kind, candidate) {
				return true
			}
		}
		return false
	}
	if len(body) >= 32<<10 && validGJSONEnvelope(body) {
		raw := bytes.TrimSpace(body)
		if raw[0] == '{' {
			fields, duplicates := responseObjectView(raw)
			input := fields["input"]
			// Path queries can select later duplicate input keys; leave ambiguous
			// envelopes and non-array inputs to the original gjson behavior.
			if !duplicates && len(input) != 0 && input[0] == '[' {
				for _, item := range responseArrayView(input) {
					if item[0] == '{' && matches(gjson.ParseBytes(validatedJSONMember(item, "type"))) {
						return true
					}
				}
				return false
			}
		}
	}
	if matches(gjson.GetBytes(body, "input.type")) {
		return true
	}
	types := gjson.GetBytes(body, "input.#.type")
	found := false
	if types.IsArray() {
		types.ForEach(func(_, value gjson.Result) bool {
			found = matches(value)
			return !found
		})
	}
	return found
}
