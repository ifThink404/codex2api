package proxy

import (
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Flat top-level tools are represented by one synthetic additional_tools item.
// A live previous_response_id already includes that item. Adding it on every
// delta changes the upstream transcript, while HTTP replay contains it only
// once. Only elide our unchanged synthetic declaration, never caller items.
func siwcReuseFlatTools(body []byte, prior string, adaptation *siwcRequestAdaptation) ([]byte, error) {
	if prior == "" || adaptation.AdditionalTools == 0 || gjson.GetBytes(body, "previous_response_id").String() == "" {
		return body, nil
	}
	// SIWC validates forced/allowed tool choices against declarations in this
	// request, before resolving the previous response. Keep those declarations.
	choice := gjson.GetBytes(body, "tool_choice")
	// The forced private acknowledgement stays at the root. It never
	// needs the caller's already-declared flat tools duplicated in a delta.
	privateAck := adaptation.compactionAck != "" && choice.Get("name").Str == adaptation.compactionAck
	if !privateAck && choice.Exists() && choice.Type != gjson.Null && !(choice.Type == gjson.String && (choice.String() == "auto" || choice.String() == "none")) {
		return body, nil
	}
	if siwcGeneratedFlatToolsHash(body, *adaptation) != prior {
		return body, nil
	}
	wire, err := sjson.DeleteBytes(body, "input.0")
	if err != nil {
		return nil, err
	}
	adaptation.ReusedAdditionalTools = adaptation.AdditionalTools
	adaptation.AdditionalTools = 0
	adaptation.sentItems--
	return wire, nil
}

func siwcGeneratedFlatToolsHash(body []byte, adaptation siwcRequestAdaptation) string {
	if adaptation.AdditionalTools == 0 {
		return ""
	}
	first := gjson.GetBytes(body, "input.0")
	if first.Get("type").String() != "additional_tools" {
		return ""
	}
	return hashRiskIdentity(first.Raw)
}

// Publish this fingerprint only after response.completed, under the socket
// lease. Explicit tool updates can supersede a root declaration, so invalidate
// our reuse shortcut rather than guessing their tool availability semantics.
func siwcNextFlatToolsHash(body []byte, adaptation siwcRequestAdaptation, prior string) string {
	next := siwcGeneratedFlatToolsHash(body, adaptation)
	if next == "" && gjson.GetBytes(body, "previous_response_id").String() != "" {
		next = prior
	}
	if next == "" {
		return ""
	}
	// The input is an array in the validated frame produced by our adapter.
	// Look at direct item types without copying or decoding tool output.
	rawInput := validatedJSONMember(body, "input")
	if len(rawInput) == 0 || rawInput[0] != '[' {
		return ""
	}
	for i, item := range responseArrayView(rawInput) {
		if !(i == 0 && adaptation.AdditionalTools > 0) && gjson.ParseBytes(validatedJSONMember(item, "type")).String() == "additional_tools" {
			return ""
		}
	}
	return next
}
