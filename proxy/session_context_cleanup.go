package proxy

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
)

// Only synchronous reads of immutable, already validated protocol values.
// No view is stored in diagnostics, request state or caches. In particular,
// parsing a container must not copy its entire text/tool payload at each level.
func sessionContextValue(raw []byte) gjson.Result {
	return gjson.Parse(borrowedJSONString(raw))
}

type sessionContextCleaner struct {
	describeMissing bool
	known           sessionContextTokenVerifier
	report          *database.SessionContextCleanup
	err             error
}

func (s *sessionContextCleaner) allowed(kind, value string) bool {
	return s.known != nil && s.known(kind, value)
}

func (s *sessionContextCleaner) remove(kind, path, itemType string) {
	s.report.Removed[kind]++
	if len(s.report.Items) < 32 {
		// Item types may point into the borrowed JSON. Diagnostics can outlive
		// this call, so keep just the small label, never its entire source body.
		s.report.Items = append(s.report.Items, database.SessionContextRemoval{Kind: kind, Path: path, ItemType: strings.Clone(itemType)})
	} else {
		s.report.OmittedItems++
	}
}

// Values and containers are borrowed until a real change requires encoding.
// The envelope maps and array slices are private, so retries retain the source.
func (s *sessionContextCleaner) scrub(raw json.RawMessage, depth int, path string, top bool) (json.RawMessage, bool, bool) {
	if depth > 64 {
		s.remove("unsupported_depth", path, "unknown")
		return nil, false, true
	}
	if responseJSONKind(raw) == '[' {
		items := responseArrayView(raw)
		kept, changed := items[:0], false
		for index, item := range items {
			cleaned, keep, modified := s.scrub(item, depth+1, path+"["+strconv.Itoa(index)+"]", false)
			changed = changed || modified
			if keep {
				kept = append(kept, cleaned)
			}
		}
		if changed {
			return marshalResponseArray(kept), true, true
		}
		return raw, true, false
	}
	if responseJSONKind(raw) != '{' {
		return raw, true, false
	}
	object, changed := responseObjectView(raw)
	get := func(field string) gjson.Result { return sessionContextValue(object[field]) }
	kind := get("type").String()
	message := responseContextMessageKind(kind, get("role").String())
	safeType := responseContextSafeKind(kind, message)
	if kind == "agent_message" || kind == "function_call_output" || (!s.describeMissing && kind == "custom_tool_call_output") {
		selected := encryptedRecoverySelection{digests: make(map[encryptedDigest]struct{})}
		visitSessionEncryptedObject(object, kind, func(token string) {
			if !s.allowed("encrypted_content", token) {
				selected.digests[encryptedProtocolDigest(kind, token)] = struct{}{}
			}
		})
		if len(selected.digests) > 0 {
			modified, diagnostic := recoverSessionEncryptedObject(object, kind, selected, s.describeMissing)
			if diagnostic.Restored+diagnostic.Omitted+diagnostic.Blocked > 0 {
				if s.report.EncryptedContext == nil {
					s.report.EncryptedContext = &database.SessionEncryptedContextCleanup{}
				}
				detail := s.report.EncryptedContext
				detail.RestoredParts += diagnostic.Restored
				detail.OmittedParts += diagnostic.Omitted
				detail.BlockedParts += diagnostic.Blocked
				if len(detail.Items) < 16 {
					detail.Items = append(detail.Items, database.SessionContextRemoval{Kind: "encrypted_content", Path: path, ItemType: strings.Clone(kind)})
				} else {
					detail.OmittedItems++
				}
			}
			if !s.describeMissing && modified && kind == "agent_message" && !sessionContextNonEmptyValue(object["content"]) {
				s.remove("empty_message", path, safeType)
				return nil, false, true
			}
			if diagnostic.Blocked > 0 {
				s.err = encryptedRecoveryContextError()
				return nil, false, true
			}
			changed = changed || modified
		}
	}
	if token := get("encrypted_content"); token.Exists() && token.Type != gjson.Null && token.String() != "" && !s.allowed("encrypted_content", token.String()) {
		category := "encrypted_content"
		if kind == "reasoning" {
			category = "reasoning"
		}
		if isEncryptedCompactionItemType(kind) {
			category = "compaction"
		}
		s.remove(category, path, safeType)
		return nil, false, true
	}
	if kind == "item_reference" && !s.allowed("item_reference", get("id").String()) {
		s.remove("item_reference", path, safeType)
		return nil, false, true
	}
	if token := get("file_id"); token.Exists() && token.Type != gjson.Null && token.String() != "" && !s.allowed("file_id", token.String()) {
		s.remove("file_reference", path, safeType)
		if !sessionContextNonEmptyValue(object["file_data"]) && !sessionContextNonEmptyValue(object["file_url"]) && responseJSONKind(object["image_url"]) != '"' {
			return nil, false, true
		}
		delete(object, "file_id")
		changed = true
	}
	for _, field := range responseContextObjectChildFields(object, kind, message) {
		child := object[field]
		shape := responseJSONKind(child)
		if field == "output" && strings.HasSuffix(kind, "_call_output") {
			// Tool JSON is opaque business data. Only typed content parts are
			// protocol state, even when an ordinary result has encrypted_content.
			if shape == '[' {
				parts := responseArrayView(child)
				kept, modified := parts[:0], false
				for index, part := range parts {
					if responseJSONKind(part) == '{' {
						fields, _ := responseObjectView(part)
						switch sessionContextValue(fields["type"]).String() {
						case "encrypted_content", "input_file", "input_image", "image_url":
							cleaned, keep, changedPart := s.scrub(part, depth+1, path+".output["+strconv.Itoa(index)+"]", false)
							modified = modified || changedPart
							if keep {
								kept = append(kept, cleaned)
							}
							continue
						}
					}
					kept = append(kept, part)
				}
				if modified {
					object[field] = marshalResponseArray(kept)
					changed = true
				}
			}
			continue
		}
		if shape != '[' && shape != '{' {
			continue
		}
		cleaned, keep, modified := s.scrub(child, depth+1, path+"."+responseContextSafeField(field), false)
		if modified {
			changed = true
			if keep {
				object[field] = cleaned
			} else {
				delete(object, field)
			}
		}
	}
	if message {
		content := get("content")
		if !content.Exists() || content.IsArray() && len(responseArrayView(object["content"])) == 0 || content.Type == gjson.String && strings.TrimSpace(content.String()) == "" {
			s.remove("empty_message", path, safeType)
			return nil, false, true
		}
	}
	if top {
		if id := get("id").String(); id != "" && kind != "item_reference" && !s.allowed("item_reference", id) {
			delete(object, "id")
			s.remove("item_id", path, safeType)
			changed = true
		}
	}
	if changed {
		return marshalResponseObject(object), true, true
	}
	return raw, true, false
}

func sessionContextNonEmptyValue(raw []byte) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) != 0 && !bytes.Equal(raw, []byte("null")) && !bytes.Equal(raw, []byte(`""`))
}

func visitSessionEncryptedObject(object map[string]json.RawMessage, kind string, visit func(string)) {
	if token := sessionContextValue(object["encrypted_content"]); token.Type == gjson.String && token.Str != "" {
		visit(token.Str)
	}
	field := "content"
	if siwcToolResultType(kind) {
		field = "output"
	}
	if responseJSONKind(object[field]) != '[' {
		return
	}
	for _, raw := range responseArrayView(object[field]) {
		if responseJSONKind(raw) != '{' {
			continue
		}
		part, _ := responseObjectView(raw)
		if sessionContextValue(part["type"]).String() != "encrypted_content" {
			continue
		}
		if token := sessionContextValue(part["encrypted_content"]); token.Type == gjson.String && token.Str != "" {
			visit(token.Str)
		}
	}
}

// The lossy migration counterpart of applyEncryptedRecoveryWithMissingContext.
// Only the two supported encrypted protocol carriers reach this function.
// Preserve large readable outputs as raw JSON instead of repeatedly decoding,
// canonicalizing and wrapping the entire item in a temporary request body.
func recoverSessionEncryptedObject(object map[string]json.RawMessage, kind string, selection encryptedRecoverySelection, describeMissing bool) (bool, encryptedRecoveryDiagnostic) {
	d := encryptedRecoveryDiagnostic{Result: "not_matched"}
	field, missing := "content", missingEncryptedMessage
	if siwcToolResultType(kind) {
		field, missing = "output", missingEncryptedToolOutput
	}
	var placeholders []json.RawMessage
	if describeMissing {
		part, _ := json.Marshal(map[string]string{"type": "input_text", "text": missing})
		placeholders = []json.RawMessage{part}
	}
	changed := false
	parts := make([]json.RawMessage, 0)
	arrayContent := responseJSONKind(object[field]) == '['
	writeParts := arrayContent
	if arrayContent {
		for _, raw := range responseArrayView(object[field]) {
			if responseJSONKind(raw) == '{' {
				part, _ := responseObjectView(raw)
				token := sessionContextValue(part["encrypted_content"]).String()
				_, rejected := selection.digests[encryptedProtocolDigest(kind, token)]
				if sessionContextValue(part["type"]).String() == "encrypted_content" && rejected {
					if text, ok := decodeSIWCAgentText(token); ok {
						restored, _ := json.Marshal(map[string]string{"type": "input_text", "text": text})
						parts = append(parts, restored)
						d.Restored++
					} else {
						parts = append(parts, placeholders...)
						d.Omitted++
					}
					changed = true
					continue
				}
			}
			parts = append(parts, raw)
		}
	}
	dropTop := false
	if token := sessionContextValue(object["encrypted_content"]).String(); token != "" {
		if _, rejected := selection.digests[encryptedProtocolDigest(kind, token)]; rejected {
			switch responseJSONKind(object[field]) {
			case 0, 'n', '"', '[', '{':
				dropTop, changed = true, true
				// A direct tool result takes precedence over its alternate cipher.
				// A delegated message can carry its actual task in a separate part.
				acceptText := (arrayContent || !sessionContextNonEmptyValue(object[field])) &&
					(kind == "agent_message" || len(parts) == 0)
				if !describeMissing && acceptText {
					if text, ok := decodeSIWCAgentText(token); ok {
						parts = append([]json.RawMessage{siwcToolTextPart(text)}, parts...)
						writeParts = true
						d.Restored++
						break
					}
				}
				parts = append(parts, placeholders...)
				d.Omitted++
			default:
				d.Blocked++
				d.Result = "plaintext_required"
				return false, d
			}
		}
	}
	if !changed {
		return false, d
	}
	if !describeMissing {
		// Keep the caller's readable value. An opaque-only task or result
		// cannot be replaced by a fabricated message or a successful empty output.
		if writeParts {
			object[field] = marshalResponseArray(parts)
		}
		if !sessionContextNonEmptyValue(object[field]) || (writeParts && len(parts) == 0) {
			if kind == "agent_message" {
				delete(object, field)
				d.Result = "recovered"
				return true, d
			}
			d.Blocked++
			d.Result = "plaintext_required"
			return false, d
		}
	} else if dropTop && responseJSONKind(object[field]) == '"' {
		// Both inputs are valid JSON strings. Join their encoded contents;
		// escaped code, Unicode and newlines need no decode/re-encode round trip.
		raw := bytes.TrimSpace(object[field])
		suffix, _ := json.Marshal("\n" + missing)
		out := make([]byte, 0, len(raw)+len(suffix)-2)
		out = append(out, raw[:len(raw)-1]...)
		out = append(out, suffix[1:]...)
		object[field] = out
	} else if !(dropTop && responseJSONKind(object[field]) == '{') {
		object[field] = marshalResponseArray(parts)
	}
	if dropTop {
		delete(object, "encrypted_content")
	}
	delete(object, "id")
	d.Result = "recovered"
	return true, d
}
