package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
)

type siwcValueDiagnostic struct {
	State string `json:"state"`
	Bytes int    `json:"json_bytes"`
}

type siwcValueEvidence struct {
	siwcValueDiagnostic
	Canonical      [32]byte
	CanonicalKnown bool
}

type siwcFieldDifference struct {
	Field    string              `json:"field"`
	Change   string              `json:"change"`
	Expected siwcValueDiagnostic `json:"expected"`
	Actual   siwcValueDiagnostic `json:"actual"`
}

// Called only for the existing <=16 KiB evidence items. Canonical fingerprints
// explain JSON formatting differences; they never influence prefix matching.
func siwcValueFingerprint(raw json.RawMessage) siwcValueEvidence {
	out := siwcValueEvidence{siwcValueDiagnostic: siwcValueDiagnostic{State: "missing", Bytes: len(raw)}}
	if len(raw) == 0 {
		return out
	}
	// Common scalar fields do not need a Decoder's buffer or object tree.
	if raw[0] != '[' && raw[0] != '{' {
		out.CanonicalKnown = true
		out.Canonical = sha256.Sum256(raw)
		switch raw[0] {
		case '"':
			var text string
			if json.Unmarshal(raw, &text) != nil {
				out.State, out.CanonicalKnown = "unknown", false
				return out
			}
			out.State = "string"
			if text == "" {
				out.State = "empty_string"
			}
			canonical, _ := json.Marshal(text)
			out.Canonical = sha256.Sum256(canonical)
		case 'n':
			out.State = "null"
		case 't', 'f':
			out.State = "boolean"
		default:
			out.State = "number"
		}
		return out
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber() // diagnostic comparison must not round large integers
	var value any
	if decoder.Decode(&value) != nil {
		out.State = "unknown"
		return out
	}
	switch v := value.(type) {
	case nil:
		out.State = "null"
	case string:
		out.State = "string"
		if v == "" {
			out.State = "empty_string"
		}
	case []any:
		out.State = "array"
		if len(v) == 0 {
			out.State = "empty_array"
		}
	case map[string]any:
		out.State = "object"
		if len(v) == 0 {
			out.State = "empty_object"
		}
	case bool:
		out.State = "boolean"
	case json.Number:
		out.State = "number"
	}
	remaining := 512
	if !siwcValueWithinBudget(value, 0, &remaining) {
		return out
	}
	if canonical, err := json.Marshal(value); err == nil {
		out.Canonical, out.CanonicalKnown = sha256.Sum256(canonical), true
	}
	return out
}

func siwcValueWithinBudget(value any, depth int, remaining *int) bool {
	*remaining = *remaining - 1
	if depth > 32 || *remaining < 0 {
		return false
	}
	switch v := value.(type) {
	case []any:
		for _, child := range v {
			if !siwcValueWithinBudget(child, depth+1, remaining) {
				return false
			}
		}
	case map[string]any:
		for _, child := range v {
			if !siwcValueWithinBudget(child, depth+1, remaining) {
				return false
			}
		}
	}
	return true
}

func siwcDescribeFieldDifference(name string, before, after siwcValueEvidence) siwcFieldDifference {
	if before.State == "" {
		before.State = "missing"
	}
	if after.State == "" {
		after.State = "missing"
	}
	d := siwcFieldDifference{Field: name, Change: "value_changed", Expected: before.siwcValueDiagnostic, Actual: after.siwcValueDiagnostic}
	switch {
	case before.State == "missing":
		d.Change = "field_added"
	case after.State == "missing":
		d.Change = "field_omitted"
	case before.State != after.State:
		d.Change = "value_state_changed"
	case !before.CanonicalKnown || !after.CanonicalKnown:
		d.Change = "unclassified_change"
	case before.Canonical == after.Canonical:
		d.Change = "json_representation"
	}
	return d
}
