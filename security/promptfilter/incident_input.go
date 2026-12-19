package promptfilter

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/tidwall/gjson"
)

// IncidentInput is the administrator's bounded view of one rejected inbound
// request. It is independent of local guard scores and candidate training data.
type IncidentInput struct {
	// Set by the gateway at refusal time, never taken from the client.
	AntiCyberAuditOnly  bool              `json:"anti_cyber_audit_only,omitempty"`
	AntiCyberVerified   bool              `json:"anti_cyber_verified,omitempty"`
	Kind                string            `json:"kind"`
	PromptText          string            `json:"prompt_text,omitempty"`
	PromptFromIncident  bool              `json:"use_incident_prompt,omitempty"`
	RecentUser          string            `json:"recent_user,omitempty"`
	RecentUserTruncated bool              `json:"recent_user_truncated,omitempty"`
	PromptTruncated     bool              `json:"prompt_truncated,omitempty"`
	Context             []IncidentSegment `json:"context,omitempty"`
	Tools               []string          `json:"tools,omitempty"`
	Truncated           bool              `json:"truncated,omitempty"`
}

type IncidentSegment struct {
	Origin SegmentOrigin `json:"origin"`
	Role   string        `json:"role,omitempty"`
	Text   string        `json:"text"`
}

const (
	incidentPromptBytes      = 12 * 1024
	incidentHistoryBytes     = 2 * 1024
	incidentContextItems     = 6
	incidentContextItemBytes = 1024
)

var incidentPrivateField = regexp.MustCompile(`(?i)("(?:authorization|proxy-authorization|cookie|set-cookie|encrypted_content|file_data|image_data|password|token|(?:access|refresh|id)[_-]token|api[_-]?key|client[_-]?secret|x-codex-turn-state)"\s*:\s*")([^"\\]|\\.)*`)
var incidentDataURI = regexp.MustCompile(`(?i)data:[^,\s"']{0,160};base64,[a-z0-9+/=_-]+`)
var incidentURLUserinfo = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s"'?#]+@`)
var incidentPrivateKey = regexp.MustCompile(`(?s)-----BEGIN(?: [A-Z0-9]+)? PRIVATE KEY-----.*?(?:-----END(?: [A-Z0-9]+)? PRIVATE KEY-----|$)`)
var incidentBearerOrFernet = regexp.MustCompile(`(?i:\bbearer\s+[a-z0-9._~+/=-]+)|\bgAAAAA[A-Za-z0-9_-]{40,}={0,2}`)

// Only inspect a bounded prefix. Never keep an unlabelled suffix of a long
// credential or attachment. Redact before clipping to the output budget.
func IncidentExcerpt(input string, budget int) (string, bool) {
	if budget <= 0 {
		return "", input != ""
	}
	sample := safeUTF8Prefix(input, budget+256)
	cut := len(sample) != len(input)
	sample = strings.TrimSpace(sample)
	sample = incidentPrivateField.ReplaceAllString(sample, "$1[REDACTED]")
	sample = incidentDataURI.ReplaceAllString(sample, "[REDACTED_DATA]")
	sample = incidentURLUserinfo.ReplaceAllString(sample, "$1[REDACTED]@")
	sample = incidentPrivateKey.ReplaceAllString(sample, "[REDACTED_PRIVATE_KEY]")
	sample = incidentBearerOrFernet.ReplaceAllString(sample, "[REDACTED]")
	sample = RedactSensitive(sample)
	// A small excerpt must not keep the complete borrowed request buffer alive.
	return strings.Clone(safeUTF8Prefix(sample, budget)), cut || len(sample) > budget
}

func appendIncidentText(dst *strings.Builder, text string, budget int) bool {
	remaining := budget - dst.Len()
	if dst.Len() != 0 {
		remaining--
	}
	part, truncated := IncidentExcerpt(text, remaining)
	if part != "" {
		if dst.Len() != 0 {
			dst.WriteByte('\n')
		}
		dst.WriteString(part)
	}
	return truncated
}

// Multipart image edits have an already parsed prompt form field. Files and
// other form fields are outside the incident excerpt.
func IncidentFormPrompt(text string) IncidentInput {
	prompt, cut := IncidentExcerpt(text, incidentPromptBytes)
	if prompt == "" {
		return IncidentInput{Kind: "no_readable_text"}
	}
	return IncidentInput{Kind: "current_user", PromptText: prompt, Truncated: cut}
}

// ReadIncidentInput is called after an explicit upstream refusal. Use the same
// current-turn and tool adapters as the guard, but read only the current user
// items and a small tail of context. Never resolve previous_response_id.
func ReadIncidentInput(body string, endpoint string) IncidentInput {
	view := IncidentInput{Kind: "no_readable_text"}
	if len(body) > 256*1024 {
		return IncidentInput{Kind: "scan_budget", Truncated: true}
	}
	root := gjson.Parse(body)
	if !root.IsObject() {
		view.Kind = "body_unavailable"
		return view
	}
	// Reuse message adapters only inside the refusal reader. The normal guard
	// builder needs no additional field, callback or branch.
	reader := envelopeBuilder{envelope: &RequestEnvelope{}, maxSegments: 64, currentUserBytes: 256*1024 + 1, auxiliaryBytes: 256*1024 + 1}
	var prompt, previous strings.Builder
	var lastAssistant string
	var recentContext [incidentContextItems]IncidentSegment
	contextCount := 0
	visit := func(origin SegmentOrigin, role, text string) {
		switch origin {
		case OriginCurrentUser:
			if appendIncidentText(&prompt, text, incidentPromptBytes) {
				view.PromptTruncated = true
				view.Truncated = true
			}
		case OriginHistory:
			if role == "assistant" && strings.TrimSpace(text) != "" {
				lastAssistant = text
			}
		case OriginToolOutput, OriginToolArguments, OriginSessionContext:
			if strings.TrimSpace(text) != "" {
				recentContext[contextCount%len(recentContext)] = IncidentSegment{Origin: origin, Text: text}
				contextCount++
			}
		}
	}
	drain := func() {
		for _, s := range reader.envelope.Segments {
			visit(s.Origin, s.Role, s.Text)
			view.Truncated = view.Truncated || s.Truncated
		}
		view.Truncated = view.Truncated || reader.envelope.Truncated
		reader.envelope.Segments = reader.envelope.Segments[:0]
		reader.auxiliarySegments = 0
		reader.currentSegments = 0
	}
	var input gjson.Result
	switch ProtocolForEndpoint(endpoint) {
	case ProtocolResponses:
		input = firstExistingResult(root, "input", "messages", "prompt")
	case ProtocolChat, ProtocolMessages:
		input = root.Get("messages")
	case ProtocolImages:
		input = root.Get("prompt")
	case ProtocolSearch:
		reader.appendResult(OriginCurrentUser, "user", root.Get("commands.search_query.#.q"))
		drain()
	}
	items := []gjson.Result{input}
	if input.IsArray() {
		items = nil
		input.ForEach(func(_, item gjson.Result) bool {
			items = append(items, item)
			return len(items) <= 512
		})
		if len(items) > 512 {
			return IncidentInput{Kind: "scan_budget", Truncated: true}
		}
	}
	selected := selectCurrentInputItems(items)
	readItem := func(item gjson.Result, current bool) {
		recordTool := func(name gjson.Result) {
			if name.Type != gjson.String || len(view.Tools) >= 8 {
				return
			}
			text, cut := IncidentExcerpt(name.Str, 96)
			if text != "" && !slices.Contains(view.Tools, text) {
				view.Tools = append(view.Tools, text)
			}
			view.Truncated = view.Truncated || cut
		}
		if kind := item.Get("type").Str; strings.Contains(kind, "call") || strings.Contains(kind, "tool") {
			recordTool(item.Get("name"))
		}
		item.Get("tool_calls").ForEach(func(_, call gjson.Result) bool { recordTool(call.Get("function.name")); return len(view.Tools) < 8 })
		item.Get("content").ForEach(func(_, block gjson.Result) bool {
			if block.Get("type").Str == "tool_use" {
				recordTool(block.Get("name"))
			}
			return len(view.Tools) < 8
		})
		if role := inputItemRole(item); role != "" {
			reader.appendMessage(item, role, current)
		} else {
			reader.appendTypedInputItem(item, current)
		}
		drain()
	}
	for i, item := range items {
		if selected[i] || i >= len(items)-incidentContextItems {
			readItem(item, selected[i])
		}
	}
	for i := max(0, contextCount-len(recentContext)); i < contextCount; i++ {
		segment := recentContext[i%len(recentContext)]
		text, cut := IncidentExcerpt(segment.Text, incidentContextItemBytes)
		view.Context = append(view.Context, IncidentSegment{Origin: segment.Origin, Text: text})
		view.Truncated = view.Truncated || cut
	}
	if prompt.Len() == 0 && contextCount == 0 && lastAssistant != "" {
		text, cut := IncidentExcerpt(lastAssistant, incidentContextItemBytes)
		view.Context = append(view.Context, IncidentSegment{Origin: OriginHistory, Role: "assistant", Text: text})
		view.Truncated = view.Truncated || cut
	}
	view.Truncated = view.Truncated || contextCount > len(recentContext) || len(items) > incidentContextItems
	view.PromptText = prompt.String()
	if view.PromptText != "" {
		view.Kind = "current_user"
		if len(view.PromptText) > 320 || !isContinuationOnly(view.PromptText) {
			return view
		}
	}
	// In a tool continuation the previous user message may still be carried in
	// this request. Keep it explicitly separate from a newly submitted prompt.
	visit = func(origin SegmentOrigin, role, text string) {
		if origin == OriginHistory && role == "user" && appendIncidentText(&previous, text, incidentHistoryBytes) {
			view.RecentUserTruncated = true
			view.Truncated = true
		}
	}
	// Do not walk past a more recent user frame with no readable text (e.g.
	// an image). An older task is not evidence for this turn.
	before := len(items)
	for i, current := range selected {
		if current {
			before = i
			break
		}
	}
	if i := previousUserCandidate(items, before); i >= 0 {
		readItem(items[i], false)
	}
	view.RecentUser = previous.String()
	if view.Kind == "current_user" {
		return view
	}
	if view.RecentUser != "" || len(view.Context) > 0 {
		view.Kind = "context_only"
	} else if id := root.Get("previous_response_id"); id.Type == gjson.String && id.Str != "" {
		view.Kind = "no_text_with_reference"
	}
	return view
}

// Bound storage and audit queue memory after JSON character escaping.
func (view *IncidentInput) BoundedJSON() json.RawMessage {
	encoded, _ := json.Marshal(view)
	if len(encoded) > 24*1024 {
		view.Context = slices.Clone(view.Context)
	}
	for len(encoded) > 24*1024 {
		view.PromptTruncated = view.PromptTruncated || view.PromptText != ""
		view.RecentUserTruncated = view.RecentUserTruncated || view.RecentUser != ""
		view.PromptText = safeUTF8Prefix(view.PromptText, len(view.PromptText)/2)
		view.RecentUser = safeUTF8Prefix(view.RecentUser, len(view.RecentUser)/2)
		for i, segment := range view.Context {
			view.Context[i].Text = safeUTF8Prefix(segment.Text, len(segment.Text)/2)
		}
		view.Truncated = true
		encoded, _ = json.Marshal(view)
	}
	return encoded
}
