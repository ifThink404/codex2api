package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func siwcDeveloperCallID(item json.RawMessage, validated bool) string {
	switch siwcInputField(item, "type", validated).String() {
	case "function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output":
		if id := siwcInputField(item, "call_id", validated); id.Type == gjson.String {
			return id.String()
		}
	}
	return ""
}

// Only historical developer call IDs need adaptation. New upstream call IDs
// and client-visible responses stay unchanged. Hash the complete ID so full
// replay and a later delta produce the same pair without persistent maps.
func adaptSIWCCallIDs(input []json.RawMessage, history [][]json.RawMessage, diag *siwcRequestAdaptation, validatedHistory bool) ([]json.RawMessage, error) {
	needsMapping := false
	for _, item := range input {
		if len(siwcDeveloperCallID(item, true)) > 64 {
			needsMapping = true
			break
		}
	}
	if !needsMapping && len(history) > 0 {
		for _, item := range history[0] {
			if len(siwcDeveloperCallID(item, validatedHistory)) > 64 {
				needsMapping = true
				break
			}
		}
	}
	if !needsMapping {
		return input, nil
	}
	ids := make(map[string]bool)
	collect := func(items []json.RawMessage, validated bool) {
		for _, item := range items {
			if id := siwcDeveloperCallID(item, validated); id != "" {
				ids[id] = true
			}
		}
	}
	collect(input, true)
	if len(history) > 0 {
		collect(history[0], validatedHistory)
	}
	replacements := make(map[string]string)
	targets := make(map[string]string)
	for original := range ids {
		if len(original) <= 64 || diag.protectedCalls[original] {
			continue
		}
		digest := sha256.Sum256([]byte(original))
		target := hex.EncodeToString(digest[:])
		if ids[target] || (targets[target] != "" && targets[target] != original) {
			return nil, ErrBadRequest("Tool call IDs conflict after normalization; use distinct call IDs of at most 64 characters")
		}
		replacements[original], targets[target] = target, original
	}
	if len(replacements) == 0 {
		return input, nil
	}
	out := append([]json.RawMessage(nil), input...)
	for i, raw := range input {
		if target, ok := replacements[siwcDeveloperCallID(raw, true)]; ok {
			encoded, err := sjson.SetBytes(raw, "call_id", target)
			if err != nil {
				return nil, err
			}
			out[i] = encoded
			diag.ToolCallIDsNormalized++
		}
	}
	return out, nil
}
