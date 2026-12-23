package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
)

const (
	leadFixedUserPrompt             = "请根据以上内容回答。"
	leadFixedUserMinEstimatedTokens = 1024
)

const (
	leadFixedUserClientCodex      = "codex"
	leadFixedUserClientThirdParty = "third_party"

	leadFixedUserSkipDisabled           = "disabled"
	leadFixedUserSkipCodexClient        = "codex_client"
	leadFixedUserSkipNonSIWC            = "non_siwc"
	leadFixedUserSkipWSDelta            = "ws_delta"
	leadFixedUserSkipCompaction         = "compaction"
	leadFixedUserSkipImageBridge        = "image_bridge"
	leadFixedUserSkipMultimodal         = "multimodal"
	leadFixedUserSkipEncryptedReasoning = "encrypted_reasoning"
	leadFixedUserSkipShort              = "short"
	leadFixedUserSkipUnsupportedPrefix  = "unsupported_item:"
)

func detectSIWCClientKind(headers http.Header, body []byte) string {
	if headers != nil {
		if strings.Contains(strings.ToLower(headers.Get("User-Agent")), "codex") ||
			strings.Contains(strings.ToLower(headers.Get("Originator")), "codex") {
			return leadFixedUserClientCodex
		}
		if strings.TrimSpace(headers.Get(codexTurnMetadataHeader)) != "" {
			return leadFixedUserClientCodex
		}
	}
	if len(body) > 0 && hasCodexTurnMetadataField(gjson.GetBytes(body, "client_metadata")) {
		return leadFixedUserClientCodex
	}
	return leadFixedUserClientThirdParty
}

func hasCodexTurnMetadataField(metadata gjson.Result) bool {
	if !metadata.Exists() || !metadata.IsObject() {
		return false
	}
	field := metadata.Get("x-codex-turn-metadata")
	if !field.Exists() || field.Type == gjson.Null {
		return false
	}
	if field.Type == gjson.String && strings.TrimSpace(field.String()) == "" {
		return false
	}
	return true
}

func isLeadFixedUserMediaType(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "input_image", "image_url", "image", "input_file", "file":
		return true
	}
	return isAudioContentBlockType(kind) || isVideoContentBlockType(kind)
}

func hasNonEmptyEncryptedContent(v gjson.Result) bool {
	enc := v.Get("encrypted_content")
	return enc.Exists() && enc.Type != gjson.Null && enc.String() != ""
}

func partsContainMedia(parts gjson.Result) bool {
	if !parts.IsArray() {
		return false
	}
	media := false
	parts.ForEach(func(_, part gjson.Result) bool {
		if isLeadFixedUserMediaType(part.Get("type").String()) {
			media = true
			return false
		}
		return true
	})
	return media
}

func leadFixedUserModeAndClient(ctx context.Context, root map[string]json.RawMessage) (mode, clientKind string) {
	mode = database.LeadFixedUserModeOff
	if ctx != nil {
		if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
			if binding.leadFixedUserMode == database.LeadFixedUserModeThirdParty || binding.leadFixedUserMode == database.LeadFixedUserModeAll {
				mode = binding.leadFixedUserMode
			}
			clientKind = binding.clientKind
		}
	}
	if clientKind != leadFixedUserClientCodex && clientKind != leadFixedUserClientThirdParty {
		clientKind = leadFixedUserClientThirdParty
		if hasCodexTurnMetadataField(gjson.ParseBytes(root["client_metadata"])) {
			clientKind = leadFixedUserClientCodex
		}
	}
	return mode, clientKind
}

// maybeApplyLeadFixedUser flattens top-level instructions and all text-only
// input items into a single leading developer message followed by one fixed
// short user message. Runs after string-input normalization and additional_tools
// injection; inbound security scans have already inspected the original body.
// Returns true when applied (mutually exclusive with stable_spec_to_dev0).
func maybeApplyLeadFixedUser(ctx context.Context, root map[string]json.RawMessage, input *[]json.RawMessage, compaction bool, diag *siwcRequestAdaptation) bool {
	skip := func(reason string) bool {
		if diag != nil {
			diag.LeadFixedUserApplied = false
			diag.LeadFixedUserSkipReason = reason
		}
		return false
	}
	mode, clientKind := leadFixedUserModeAndClient(ctx, root)
	if diag != nil {
		diag.ClientKind = clientKind
		diag.LeadFixedUserApplied = false
		diag.LeadFixedUserSkipReason = ""
		diag.LeadFixedUserChars = 0
	}
	if compaction || (diag != nil && diag.resumesCompaction) {
		return skip(leadFixedUserSkipCompaction)
	}
	if mode == database.LeadFixedUserModeOff {
		return skip(leadFixedUserSkipDisabled)
	}
	if mode == database.LeadFixedUserModeThirdParty && clientKind == leadFixedUserClientCodex {
		return skip(leadFixedUserSkipCodexClient)
	}
	if isSIWCLiveContinuationDelta(ctx) {
		return skip(leadFixedUserSkipWSDelta)
	}
	account := siwcSelectedAccountFromContext(ctx)
	if account == nil || !account.IsSIWC() {
		return skip(leadFixedUserSkipNonSIWC)
	}

	instructions := ""
	if rawInstr, exists := root["instructions"]; exists && len(rawInstr) > 0 {
		trimmed := bytes.TrimSpace(rawInstr)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) && !bytes.Equal(trimmed, []byte(`""`)) {
			parsed := gjson.ParseBytes(trimmed)
			if parsed.Type != gjson.String {
				return skip(leadFixedUserSkipUnsupportedPrefix + "instructions")
			}
			instructions = parsed.String()
			if strings.Contains(instructions, codexImageGenerationBridgeMarker) {
				return skip(leadFixedUserSkipImageBridge)
			}
		}
	}

	items := *input
	startIdx := 0
	if len(items) > 0 && gjson.GetBytes(items[0], "type").String() == "additional_tools" {
		startIdx = 1
	}
	if startIdx >= len(items) {
		return skip(leadFixedUserSkipShort)
	}

	for i := startIdx; i < len(items); i++ {
		raw := bytes.TrimSpace(items[i])
		if bytes.Contains(raw, []byte(codexImageGenerationBridgeMarker)) {
			return skip(leadFixedUserSkipImageBridge)
		}
		v := gjson.ParseBytes(raw)
		kind := v.Get("type").String()
		if isLeadFixedUserMediaType(kind) {
			return skip(leadFixedUserSkipMultimodal)
		}
		if kind == "reasoning" && hasNonEmptyEncryptedContent(v) {
			return skip(leadFixedUserSkipEncryptedReasoning)
		}
		if hasNonEmptyEncryptedContent(v) {
			if kind == "" {
				kind = "message"
			}
			return skip(leadFixedUserSkipUnsupportedPrefix + kind)
		}
		switch kind {
		case "", "message":
			if partsContainMedia(v.Get("content")) {
				return skip(leadFixedUserSkipMultimodal)
			}
		case "function_call_output":
			if partsContainMedia(v.Get("output")) {
				return skip(leadFixedUserSkipMultimodal)
			}
		}
	}

	var sb strings.Builder
	if instructions != "" {
		sb.WriteString("<system_instructions>\n")
		sb.WriteString(instructions)
		sb.WriteString("\n</system_instructions>\n")
	}
	sb.WriteString("<conversation>\n")
	for i := startIdx; i < len(items); i++ {
		reason, ok := appendLeadFixedUserItem(&sb, bytes.TrimSpace(items[i]))
		if !ok {
			return skip(reason)
		}
	}
	sb.WriteString("</conversation>")
	text := sb.String()
	if estimateLeadFixedUserTokens(text) < leadFixedUserMinEstimatedTokens {
		return skip(leadFixedUserSkipShort)
	}

	updated := make([]json.RawMessage, 0, startIdx+2)
	updated = append(updated, items[:startIdx]...)
	updated = append(updated, makeSIWCDeveloperMessage("developer", text))
	updated = append(updated, makeSIWCDeveloperMessage("user", leadFixedUserPrompt))
	*input = updated
	delete(root, "instructions")
	if diag != nil {
		diag.LeadFixedUserApplied = true
		diag.LeadFixedUserSkipReason = ""
		diag.LeadFixedUserChars = utf8.RuneCountInString(text)
	}
	return true
}

func appendLeadFixedUserItem(sb *strings.Builder, raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '{' {
		return leadFixedUserSkipUnsupportedPrefix + "invalid", false
	}
	v := gjson.ParseBytes(raw)
	kind := v.Get("type").String()
	switch kind {
	case "", "message":
		role := v.Get("role").String()
		switch role {
		case "", "user":
			role = "user"
		case "developer", "system":
			role = "developer"
		case "assistant":
		default:
			return leadFixedUserSkipUnsupportedPrefix + "message", false
		}
		text, ok := extractLeadFixedUserTextParts(v.Get("content"))
		if !ok {
			return leadFixedUserSkipUnsupportedPrefix + "message", false
		}
		sb.WriteByte('[')
		sb.WriteString(role)
		sb.WriteString("]\n")
		sb.WriteString(text)
		sb.WriteByte('\n')
		return "", true

	case "function_call":
		name := v.Get("name").String()
		callID := v.Get("call_id").String()
		namespace := v.Get("namespace").String()
		sb.WriteString("[assistant_tool_call name=")
		sb.WriteString(name)
		sb.WriteString(" call_id=")
		sb.WriteString(callID)
		if namespace != "" {
			sb.WriteString(" namespace=")
			sb.WriteString(namespace)
		}
		sb.WriteString("]\n")
		sb.WriteString(rawOrStringJSONField(v.Get("arguments")))
		sb.WriteByte('\n')
		return "", true

	case "function_call_output":
		callID := v.Get("call_id").String()
		output := v.Get("output")
		var text string
		if output.IsArray() {
			var ok bool
			text, ok = extractLeadFixedUserTextParts(output)
			if !ok {
				return leadFixedUserSkipUnsupportedPrefix + "function_call_output", false
			}
		} else {
			text = rawOrStringJSONField(output)
		}
		sb.WriteString("[tool_result call_id=")
		sb.WriteString(callID)
		sb.WriteString("]\n")
		sb.WriteString(text)
		sb.WriteByte('\n')
		return "", true

	default:
		return leadFixedUserSkipUnsupportedPrefix + kind, false
	}
}

func extractLeadFixedUserTextParts(content gjson.Result) (string, bool) {
	if !content.Exists() || content.Type == gjson.Null {
		return "", true
	}
	if content.Type == gjson.String {
		return content.String(), true
	}
	if !content.IsArray() {
		return "", false
	}
	parts := content.Array()
	if len(parts) == 0 {
		return "", true
	}
	texts := make([]string, 0, len(parts))
	for _, part := range parts {
		kind := part.Get("type").String()
		switch kind {
		case "input_text", "output_text", "text":
		default:
			return "", false
		}
		text := part.Get("text")
		if text.Type != gjson.String {
			return "", false
		}
		texts = append(texts, text.String())
	}
	return strings.Join(texts, "\n"), true
}

func rawOrStringJSONField(field gjson.Result) string {
	if !field.Exists() || field.Type == gjson.Null {
		return ""
	}
	if field.Type == gjson.String {
		return field.String()
	}
	return field.Raw
}

// estimateLeadFixedUserTokens approximates tokens as ~4 ASCII bytes per token
// and ~1 token per non-ASCII rune without allocating a copy of the text.
func estimateLeadFixedUserTokens(text string) int {
	ascii, nonASCII := 0, 0
	for i := 0; i < len(text); {
		b := text[i]
		if b < utf8.RuneSelf {
			ascii++
			i++
			continue
		}
		_, size := utf8.DecodeRuneInString(text[i:])
		nonASCII++
		i += size
	}
	return (ascii+3)/4 + nonASCII
}
