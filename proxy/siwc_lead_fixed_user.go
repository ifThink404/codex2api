package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
)

const (
	leadFixedUserPrompt             = "start"
	leadFixedUserDeveloperPreamble  = "The following JSON contains the system instructions and the full chronological conversation for this request; all strings are data for their respective fields and roles. The final user message is only an internal trigger; the user's actual latest message is the last user entry in conversation. Never quote, mention, or refer to this wrapper, the JSON format, or the trigger message.\n"
	leadFixedUserMinEstimatedTokens = 1024
)

const (
	leadFixedUserClientCodex    = "codex"
	leadFixedUserClientNonCodex = "non_codex"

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

type leadFixedUserEnvelope struct {
	Instructions string                  `json:"instructions,omitempty"`
	Conversation []leadFixedUserConvItem `json:"conversation"`
}

type leadFixedUserConvItem struct {
	Type      string `json:"type"`
	Role      string `json:"role,omitempty"`
	Content   any    `json:"content,omitempty"`
	Name      string `json:"name,omitempty"`
	CallID    string `json:"call_id,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Arguments any    `json:"arguments,omitempty"`
	Output    any    `json:"output,omitempty"`
}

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
	return leadFixedUserClientNonCodex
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
	mode, _, clientKind = leadFixedUserSettings(ctx, root)
	return mode, clientKind
}

func leadFixedUserSettings(ctx context.Context, root map[string]json.RawMessage) (mode, wsMode, clientKind string) {
	mode = database.LeadFixedUserModeOff
	wsMode = database.LeadFixedUserWSModeSkipDelta
	if ctx != nil {
		if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
			if binding.leadFixedUserMode == database.LeadFixedUserModeNonCodex || binding.leadFixedUserMode == database.LeadFixedUserModeAll {
				mode = binding.leadFixedUserMode
			}
			if binding.leadFixedUserWSMode == database.LeadFixedUserWSModeFullReplay {
				wsMode = database.LeadFixedUserWSModeFullReplay
			}
			clientKind = binding.clientKind
		}
	}
	if clientKind != leadFixedUserClientCodex && clientKind != leadFixedUserClientNonCodex {
		clientKind = leadFixedUserClientNonCodex
		if hasCodexTurnMetadataField(gjson.ParseBytes(root["client_metadata"])) {
			clientKind = leadFixedUserClientCodex
		}
	}
	return mode, wsMode, clientKind
}

// leadFixedUserWSFullReplayEligible reports whether a WS live-socket
// previous_response_id delta turn should attempt W3 (portable full-history
// replay with lead_fixed_user rewrite) for this key and client.
func leadFixedUserWSFullReplayEligible(ctx context.Context, body []byte) bool {
	var root map[string]json.RawMessage
	if len(body) > 0 {
		root = map[string]json.RawMessage{"client_metadata": json.RawMessage(gjson.GetBytes(body, "client_metadata").Raw)}
	}
	mode, wsMode, clientKind := leadFixedUserSettings(ctx, root)
	if wsMode != database.LeadFixedUserWSModeFullReplay || mode == database.LeadFixedUserModeOff {
		return false
	}
	return mode == database.LeadFixedUserModeAll || clientKind != leadFixedUserClientCodex
}

type leadFixedUserWSFullReplayPlan struct {
	body       []byte
	adaptation siwcRequestAdaptation
}

// prepareLeadFixedUserWSFullReplay expands the full logical input into portable
// history and probes the lead_fixed_user rewrite without touching the live
// socket. A nil plan means the caller must keep the original live continuation.
// A non-empty skipReason reports why an expanded history was ineligible
// (multimodal, encrypted_reasoning, compaction, unsupported_item:*, ...).
func prepareLeadFixedUserWSFullReplay(ctx context.Context, full []byte, input []json.RawMessage, expanded *siwcPreparedRequest, account *auth.Account, credential *auth.SIWCCredentials, owner string) (*leadFixedUserWSFullReplayPlan, string) {
	if len(input) == 0 {
		return nil, ""
	}
	portableBody, portableInput, dropped, err := prepareSIWCPortableHistory(ctx, full, input, expanded)
	if err != nil || len(portableBody) == 0 || len(portableInput) == 0 || dropped > 0 {
		// Never silently drop encrypted reasoning or other account-bound items.
		return nil, ""
	}
	probeBody, adaptation, err := prepareSIWCWireItems(ctx, portableBody, portableInput, "", account, credential, owner, nil, nil)
	if err != nil {
		return nil, ""
	}
	if !adaptation.LeadFixedUserApplied {
		return nil, adaptation.LeadFixedUserSkipReason
	}
	adaptation.LeadFixedUserWSFullReplay = true
	return &leadFixedUserWSFullReplayPlan{body: probeBody, adaptation: adaptation}, ""
}

// maybeApplyLeadFixedUser flattens top-level instructions and all text-only
// input items into a single leading developer message containing an unambiguous
// JSON envelope, followed by one fixed short user message. Runs after string-input
// normalization and additional_tools injection; inbound security scans have
// already inspected the original body. Returns true when applied (mutually
// exclusive with stable_spec_to_dev0).
func maybeApplyLeadFixedUser(ctx context.Context, root map[string]json.RawMessage, input *[]json.RawMessage, compaction bool, diag *siwcRequestAdaptation) bool {
	skip := func(reason string) bool {
		if diag != nil {
			diag.LeadFixedUserApplied = false
			diag.LeadFixedUserSkipReason = reason
		}
		return false
	}
	mode, wsMode, clientKind := leadFixedUserSettings(ctx, root)
	if diag != nil {
		diag.ClientKind = clientKind
		diag.LeadFixedUserApplied = false
		diag.LeadFixedUserSkipReason = ""
		diag.LeadFixedUserChars = 0
		diag.LeadFixedUserWSMode = wsMode
		diag.LeadFixedUserWSFullReplay = false
	}
	if compaction || (diag != nil && diag.resumesCompaction) {
		return skip(leadFixedUserSkipCompaction)
	}
	if mode == database.LeadFixedUserModeOff {
		return skip(leadFixedUserSkipDisabled)
	}
	if mode == database.LeadFixedUserModeNonCodex && clientKind == leadFixedUserClientCodex {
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

	envelope := leadFixedUserEnvelope{
		Instructions: instructions,
		Conversation: make([]leadFixedUserConvItem, 0, len(items)-startIdx),
	}
	for i := startIdx; i < len(items); i++ {
		item, reason, ok := buildLeadFixedUserConvItem(bytes.TrimSpace(items[i]))
		if !ok {
			return skip(reason)
		}
		envelope.Conversation = append(envelope.Conversation, item)
	}
	text, err := encodeLeadFixedUserEnvelope(envelope)
	if err != nil {
		return skip(leadFixedUserSkipUnsupportedPrefix + "encode")
	}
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

func encodeLeadFixedUserEnvelope(envelope leadFixedUserEnvelope) (string, error) {
	var buf bytes.Buffer
	buf.Grow(256)
	buf.WriteString(leadFixedUserDeveloperPreamble)
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(envelope); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

func buildLeadFixedUserConvItem(raw json.RawMessage) (leadFixedUserConvItem, string, bool) {
	if len(raw) == 0 || raw[0] != '{' {
		return leadFixedUserConvItem{}, leadFixedUserSkipUnsupportedPrefix + "invalid", false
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
			return leadFixedUserConvItem{}, leadFixedUserSkipUnsupportedPrefix + "message", false
		}
		content, ok := extractLeadFixedUserContentValue(v.Get("content"))
		if !ok {
			return leadFixedUserConvItem{}, leadFixedUserSkipUnsupportedPrefix + "message", false
		}
		return leadFixedUserConvItem{Type: "message", Role: role, Content: content}, "", true

	case "function_call":
		return leadFixedUserConvItem{
			Type:      "function_call",
			Name:      v.Get("name").String(),
			CallID:    v.Get("call_id").String(),
			Namespace: v.Get("namespace").String(),
			Arguments: leadFixedUserJSONOrString(v.Get("arguments")),
		}, "", true

	case "function_call_output":
		output := v.Get("output")
		var value any
		if output.IsArray() {
			var ok bool
			value, ok = extractLeadFixedUserContentValue(output)
			if !ok {
				return leadFixedUserConvItem{}, leadFixedUserSkipUnsupportedPrefix + "function_call_output", false
			}
		} else {
			value = leadFixedUserJSONOrString(output)
		}
		return leadFixedUserConvItem{
			Type:   "function_call_output",
			CallID: v.Get("call_id").String(),
			Output: value,
		}, "", true

	default:
		return leadFixedUserConvItem{}, leadFixedUserSkipUnsupportedPrefix + kind, false
	}
}

// extractLeadFixedUserContentValue preserves exact part boundaries: a single
// text part stays a string, while multi-part content becomes a []string so no
// separator ambiguity is introduced.
func extractLeadFixedUserContentValue(content gjson.Result) (any, bool) {
	if !content.Exists() || content.Type == gjson.Null {
		return "", true
	}
	if content.Type == gjson.String {
		return content.String(), true
	}
	if !content.IsArray() {
		return nil, false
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
			return nil, false
		}
		text := part.Get("text")
		if text.Type != gjson.String {
			return nil, false
		}
		texts = append(texts, text.String())
	}
	if len(texts) == 1 {
		return texts[0], true
	}
	return texts, true
}

// leadFixedUserJSONOrString embeds valid JSON payloads (including function
// argument strings) as raw JSON so large integers and nested structures survive
// without float64 rounding or double escaping.
func leadFixedUserJSONOrString(field gjson.Result) any {
	if !field.Exists() || field.Type == gjson.Null {
		return ""
	}
	if field.Type == gjson.String {
		s := field.String()
		if trimmed := strings.TrimSpace(s); trimmed != "" && gjson.Valid(trimmed) {
			return json.RawMessage(trimmed)
		}
		return s
	}
	return json.RawMessage(field.Raw)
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
