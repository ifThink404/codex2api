package proxy

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/codex2api/database"
)

// The containing search request has already been validated as JSON. Borrow
// structural views and project only readable data; never inspect text, tool
// arguments or tool results for protocol fields.
func prepareSIWCSearchInput(raw json.RawMessage, explicitCommands bool, d *database.SearchInputDiagnostic) ([]json.RawMessage, error) {
	return prepareSIWCSearchInputWithPolicy(raw, explicitCommands, d, currentEncryptedInputPolicy())
}

func prepareSIWCSearchInputWithPolicy(raw json.RawMessage, explicitCommands bool, d *database.SearchInputDiagnostic, policy encryptedInputPolicy) ([]json.RawMessage, error) {
	d.ItemIndex, d.ItemType = -1, "input"
	switch responseJSONKind(raw) {
	case 0, 'n':
		return nil, nil
	case '"':
		var text string
		_ = json.Unmarshal(raw, &text)
		if strings.TrimSpace(text) == "" {
			return nil, nil
		}
		return []json.RawMessage{siwcSearchTextMessage("user", text)}, nil
	case '[':
	default:
		return nil, searchInputFailure(d, "invalid_input_shape", "input", "Search input must be text or an array of history items")
	}
	items := responseArrayView(raw)
	if len(items) > 64 {
		return nil, searchInputFailure(d, "too_many_items", "input", "Search supports at most 64 history items")
	}
	input := make([]json.RawMessage, 0, len(items))
	for index, rawItem := range items {
		d.ItemIndex, d.ItemType = index, "unknown"
		if responseJSONKind(rawItem) != '{' {
			return nil, searchInputFailure(d, "invalid_item_shape", "input", "Search history items must be objects")
		}
		item, duplicates := responseObjectView(rawItem)
		if duplicates {
			return nil, searchInputFailure(d, "duplicate_fields", "input", "Search history items must not contain duplicate fields")
		}
		var kind string
		if v := item["type"]; len(v) > 0 && json.Unmarshal(v, &kind) != nil {
			return nil, searchInputFailure(d, "invalid_item_type", "type", "Search history item type must be a string")
		}
		if kind == "" {
			kind = "message"
		}
		// Only protocol enum values may enter diagnostics, never a caller's
		// arbitrary type string (which could itself contain a credential).
		switch kind {
		case "message", "reasoning", "compaction", "agent_message", "function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output", "web_search_call", "additional_tools", "configuration_update":
			d.ItemType = kind
		default:
			return nil, searchInputFailure(d, "unsupported_item_type", "type", "Search history contains an unsupported item; provide readable text context")
		}
		opaqueBefore := d.OpaquePartsOmitted
		if policy.enabled && protectedEncryptedItem(rawItem) {
			return nil, searchInputFailure(d, "protected_encrypted_history", "input", "Standalone search cannot replay encrypted history. Send readable search input or use the Responses endpoint.")
		}
		if policy.readableTools && siwcToolResultType(kind) {
			// This adapter embeds tool history in a text message. Handle typed
			// encrypted parts before they can be serialized into that text.
			_, omitted, unavailable := siwcReadableToolOutput(item)
			d.OpaquePartsOmitted += omitted
			if unavailable {
				// An unavailable tool result supplies no search query.
				continue
			}
		}
		for _, field := range []string{"encrypted_content", "encrypted_function_args"} {
			value := bytes.TrimSpace(item[field])
			if len(value) == 0 || bytes.Equal(value, []byte("null")) || bytes.Equal(value, []byte(`""`)) {
				continue
			}
			if value[0] != '"' {
				return nil, searchInputFailure(d, "invalid_encrypted_history", field, "Encrypted search history must be a string")
			}
			if err := omitSIWCSearchOpaqueHistory(explicitCommands, d, field); err != nil {
				return nil, err
			}
		}
		switch kind {
		case "compaction":
			if d.OpaquePartsOmitted == opaqueBefore {
				return nil, searchInputFailure(d, "invalid_compaction", "encrypted_content", "Search compaction history is missing its encrypted content")
			}
			continue
		case "additional_tools", "configuration_update":
			// Main-turn tool catalogs and inference settings do not configure
			// this independent search. Do not forward them as instructions.
			if v := item["content"]; len(v) > 0 && !bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return nil, searchInputFailure(d, "unsupported_control_content", "content", "Search configuration history must not contain message content")
			}
			continue
		case "function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output", "web_search_call":
			// Retain actual tool data and call correlation. Everything else is
			// a protocol envelope, including account/device/turn metadata.
			for field := range item {
				switch field {
				case "type", "call_id", "name", "namespace", "arguments", "input", "output", "action", "status":
				default:
					delete(item, field)
				}
			}
			encoded, _ := json.Marshal(item)
			input = append(input, siwcHistoricalTool(encoded))
			continue
		}
		role := "user"
		if kind == "message" {
			role = ""
			if json.Unmarshal(item["role"], &role) != nil || (role != "user" && role != "assistant" && role != "developer" && role != "system") {
				return nil, searchInputFailure(d, "unsupported_role", "role", "Unsupported search input role")
			}
		}
		text, err := siwcSearchReadableText(item["content"], "content", kind == "reasoning", explicitCommands, d)
		if err != nil {
			return nil, err
		}
		if kind == "reasoning" {
			summary, err := siwcSearchReadableText(item["summary"], "summary", true, explicitCommands, d)
			if err != nil {
				return nil, err
			}
			if summary != "" {
				if text != "" {
					summary += "\n"
				}
				text = summary + text
			}
		}
		if strings.TrimSpace(text) == "" {
			if kind == "reasoning" || d.OpaquePartsOmitted > opaqueBefore {
				continue
			}
			return nil, searchInputFailure(d, "missing_text", "content", "Search input messages require nonempty text content")
		}
		if kind == "reasoning" || kind == "agent_message" {
			role = "assistant"
		}
		input = append(input, siwcSearchTextMessage(role, text))
	}
	d.ItemIndex, d.ItemType, d.Field, d.ContentType = -1, "input", "", ""
	if d.OpaquePartsOmitted > 0 {
		d.Reason, d.Action = "encrypted_history", "omitted_with_explicit_commands"
		if !explicitCommands {
			d.Action = "omitted_unreadable_tool_result"
		}
	}
	return input, nil
}

func siwcSearchTextMessage(role, text string) json.RawMessage {
	out, _ := json.Marshal(struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}{role, text})
	return out
}

func searchInputFailure(d *database.SearchInputDiagnostic, reason, field, message string) error {
	d.Reason, d.Field, d.Action = reason, field, "rejected"
	return ErrBadRequest(message)
}

func omitSIWCSearchOpaqueHistory(explicitCommands bool, d *database.SearchInputDiagnostic, field string) error {
	if !explicitCommands {
		return searchInputFailure(d, "encrypted_history_requires_commands", field, "Encrypted search history cannot be read here; provide explicit search commands or readable text context without encrypted history")
	}
	d.OpaquePartsOmitted++
	return nil
}

// Unknown annotation/identity fields are not copied. Text is decoded once and
// appended with a builder, rather than repeatedly joining the entire prefix.
func siwcSearchReadableText(raw json.RawMessage, field string, reasoning, explicitCommands bool, d *database.SearchInputDiagnostic) (string, error) {
	switch responseJSONKind(raw) {
	case 0, 'n':
		return "", nil
	case '"':
		var text string
		_ = json.Unmarshal(raw, &text)
		return text, nil
	case '[':
	default:
		return "", searchInputFailure(d, "invalid_content_shape", field, "Search context must contain text or text content parts")
	}
	var text strings.Builder
	for _, part := range responseArrayView(raw) {
		if responseJSONKind(part) != '{' {
			return "", searchInputFailure(d, "invalid_content_part", field, "Search text content parts must be objects")
		}
		fields, duplicates := responseObjectView(part)
		if duplicates {
			return "", searchInputFailure(d, "duplicate_content_fields", field, "Search text content parts must not contain duplicate fields")
		}
		var kind string
		_ = json.Unmarshal(fields["type"], &kind)
		d.ContentType = "unknown"
		switch kind {
		case "input_text", "output_text", "text", "summary_text", "reasoning_text", "encrypted_content", "input_image", "input_file", "input_audio":
			d.ContentType = kind
		}
		if kind == "encrypted_content" {
			if err := omitSIWCSearchOpaqueHistory(explicitCommands, d, field); err != nil {
				return "", err
			}
			continue
		}
		if kind != "input_text" && kind != "output_text" && kind != "text" && !(reasoning && (kind == "summary_text" || kind == "reasoning_text")) {
			return "", searchInputFailure(d, "unsupported_content_type", field, "Search input supports text content only")
		}
		var value string
		if responseJSONKind(fields["text"]) != '"' || json.Unmarshal(fields["text"], &value) != nil {
			return "", searchInputFailure(d, "invalid_text", field, "Search text content must be a string")
		}
		if value == "" {
			continue
		}
		if text.Len() > 0 {
			text.WriteByte('\n')
		}
		text.WriteString(value)
	}
	d.ContentType = ""
	return text.String(), nil
}
