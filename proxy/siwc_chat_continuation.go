package proxy

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/tidwall/gjson"
)

func siwcChatRequest(ctx context.Context) bool {
	binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	return binding != nil && binding.chat
}

// Responses returns opaque reasoning and output-only fields that Chat cannot
// echo. Compare the exact visible round-trip produced by our Chat adapter, not
// a prefix with arbitrarily missing items. The proof lives only on this socket;
// a new socket or changed history must send the caller's complete input.
func siwcChatCompletedProjection(event []byte) ([]json.RawMessage, []byte, bool) {
	output := gjson.GetBytes(event, "response.output")
	if !output.IsArray() {
		return nil, nil, false
	}
	var text strings.Builder
	valid := true
	output.ForEach(func(_, item gjson.Result) bool {
		if status := item.Get("status").String(); status != "" && status != "completed" {
			valid = false
			return false
		}
		switch item.Get("type").String() {
		case "reasoning", "function_call", "custom_tool_call":
		case "message":
			if item.Get("role").String() != "assistant" || !item.Get("content").IsArray() {
				valid = false
				return false
			}
			item.Get("content").ForEach(func(_, part gjson.Result) bool {
				if part.Get("type").String() != "output_text" || part.Get("text").Type != gjson.String {
					valid = false
					return false
				}
				text.WriteString(part.Get("text").String())
				return true
			})
		default:
			valid = false // Do not infer a projection for unknown output kinds.
		}
		return valid
	})
	if !valid {
		return nil, nil, false
	}
	calls, err := ExtractToolCallsFromOutputValidated(event)
	if err != nil || text.Len() == 0 && len(calls) == 0 {
		return nil, nil, false
	}
	visible := BuildCompactChatResponse("", "", 0, text.String(), "", calls, nil, "", "")
	var message openAIMessage
	if json.Unmarshal([]byte(gjson.GetBytes(visible, "choices.0.message").Raw), &message) != nil {
		return nil, nil, false
	}
	items, _, err := convertMessagesToInputSlice([]openAIMessage{message}, true)
	if err != nil {
		return nil, nil, false
	}
	projected := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		value, err := json.Marshal(item)
		if err != nil {
			return nil, nil, false
		}
		projected = append(projected, value)
	}
	proofEvent, err := json.Marshal(map[string]any{"response": map[string]any{"output": projected}})
	return projected, proofEvent, err == nil
}

func (p *siwcConnection) rememberChatProjection(input []json.RawMessage, event []byte, baseHashes [][32]byte, compact bool) {
	projected, proof, known := siwcChatCompletedProjection(event)
	if !known || len(baseHashes) != 0 || len(p.hashes) < len(input) || len(input)+len(projected) > siwcHistoryMaxItems {
		p.hashes, p.evidence = nil, nil
		return
	}
	// Reuse the original input hash storage; never retain a second full history
	// or opaque reasoning blob per pooled socket.
	p.hashes = append(p.hashes[:len(input)], siwcItemHashes(projected)...)
	p.evidence = siwcCompletedEvidence(input, proof, 0, compact)
}
