package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
)

type responsesInputDiagnostic struct {
	TurnReasoningEffort        string                        `json:"turn_reasoning_effort,omitempty"`
	ItemTypes                  map[string]int                `json:"item_types,omitempty"`
	SpecialItemSamples         []responsesInputItemSample    `json:"special_item_samples,omitempty"`
	CompactionMetadata         *compactionMetadataDiagnostic `json:"compaction_metadata,omitempty"`
	Tools                      *database.SessionToolSummary  `json:"tools,omitempty"`
	Mode                       string                        `json:"mode"`
	JSONBytes                  int                           `json:"json_bytes"`
	InputKind                  string                        `json:"input_kind"`
	InputItems                 int                           `json:"input_items"`
	MetadataCompaction         bool                          `json:"metadata_compaction"`
	ProtocolTriggerCount       int                           `json:"protocol_trigger_count"`
	TriggerAtEnd               bool                          `json:"trigger_at_end"`
	CompactionItems            int                           `json:"compaction_items"`
	EncryptedCompactionItems   int                           `json:"encrypted_compaction_items"`
	EncryptedCompactionBytes   int                           `json:"encrypted_compaction_bytes"`
	CompactionItemsWithID      int                           `json:"compaction_items_with_id"`
	PreviousResponseIDPresent  bool                          `json:"previous_response_id_present"`
	SummaryPrefixItems         int                           `json:"summary_prefix_items"`
	ToolOutputPlaceholderItems int                           `json:"tool_output_placeholder_items"`
}

// Routine logs carry byte counts only. Full inventory collectors remain
// available to explicit diagnostics/tests, but are not run for every request.
func (shape responsesInputDiagnostic) MarshalJSON() ([]byte, error) {
	if shape.Mode == "summary" {
		return json.Marshal(struct {
			Mode                string `json:"mode"`
			JSONBytes           int    `json:"json_bytes"`
			TurnReasoningEffort string `json:"turn_reasoning_effort,omitempty"`
		}{shape.Mode, shape.JSONBytes, shape.TurnReasoningEffort})
	}
	type full responsesInputDiagnostic
	return json.Marshal(full(shape))
}

type responsesInputItemSample struct {
	Index    int    `json:"index"`
	Type     string `json:"type"`
	TypeHash string `json:"type_hash,omitempty"`
}

func (shape *responsesInputDiagnostic) recordItemType(item gjson.Result) {
	kind := item.Get("type").String()
	if kind == "" && item.Get("role").Exists() {
		kind = "message"
	}
	special, hash := false, ""
	switch kind {
	case "message", "function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output", "reasoning", "compaction", "compaction_summary", "compaction_trigger", "item_reference", "additional_tools", "web_search_call", "programmatic_tool_call", "programmatic_tool_call_output":
	case "multi_agent_call", "multi_agent_call_output", "agent_message", "tool_search_call", "tool_search_output", "mcp_call", "mcp_list_tools", "mcp_approval_request", "mcp_approval_response", "computer_call", "computer_call_output", "code_interpreter_call", "image_generation_call", "file_search_call", "shell_call", "shell_call_output", "local_shell_call", "local_shell_call_output", "apply_patch_call", "apply_patch_call_output":
		special = true
	default:
		// Unknown discriminator values can contain private client data.
		digest := sha256.Sum256([]byte(kind))
		hash, kind, special = hex.EncodeToString(digest[:12]), "other", true
	}
	if shape.ItemTypes == nil {
		shape.ItemTypes = make(map[string]int)
	}
	// Parsed string fields can otherwise keep the entire request JSON alive.
	kind = strings.Clone(kind)
	shape.ItemTypes[kind]++
	if special && len(shape.SpecialItemSamples) < 8 {
		shape.SpecialItemSamples = append(shape.SpecialItemSamples, responsesInputItemSample{Index: shape.InputItems - 1, Type: kind, TypeHash: hash})
	}
}

func diagnoseResponsesInput(body []byte, headers http.Header, endpoint string) *responsesInputDiagnostic {
	if !gjson.ValidBytes(body) {
		return nil
	}
	root := gjson.ParseBytes(body)
	return diagnoseResponsesInputFromRoot(root, len(body), headers, endpoint)
}

func diagnoseResponsesInputFromRoot(root gjson.Result, bodyBytes int, headers http.Header, endpoint string) *responsesInputDiagnostic {
	input := root.Get("input")
	metadata := diagnosticMetadataObject(root.Get("client_metadata.x-codex-turn-metadata"))
	metadataCompaction := turnMetadataIndicatesCompaction(metadata.Raw) || turnMetadataIndicatesCompaction(headers.Get(codexTurnMetadataHeader))
	compactEndpoint := strings.HasSuffix(strings.TrimRight(endpoint, "/"), "/responses/compact")
	if !input.Exists() && !metadataCompaction && !compactEndpoint {
		return nil
	}
	shape := &responsesInputDiagnostic{
		Tools: summarizeSessionToolsFromRoot(root),
		Mode:  "ordinary", JSONBytes: bodyBytes, InputKind: "absent", MetadataCompaction: metadataCompaction,
		PreviousResponseIDPresent: strings.TrimSpace(root.Get("previous_response_id").String()) != "",
	}
	inspect := func(item gjson.Result) {
		shape.InputItems++
		shape.recordItemType(item)
		shape.TriggerAtEnd = isDirectCompactionTrigger(item)
		if shape.TriggerAtEnd {
			shape.ProtocolTriggerCount++
		}
		if isResponsesCompactionItemType(item.Get("type").String()) {
			shape.CompactionItems++
			if item.Get("id").Exists() {
				shape.CompactionItemsWithID++
			}
			if encrypted := item.Get("encrypted_content"); encrypted.Type == gjson.String && encrypted.String() != "" {
				shape.EncryptedCompactionItems++
				shape.EncryptedCompactionBytes += len(encrypted.String())
			}
		}
		if item.Get("role").String() == "developer" {
			content := item.Get("content")
			summaryPrefix := content.Type == gjson.String && strings.HasPrefix(content.String(), responsesCompactionSummaryPrefix)
			if content.IsArray() {
				content.ForEach(func(_, part gjson.Result) bool {
					if part.Get("type").String() == "input_text" && strings.HasPrefix(part.Get("text").String(), responsesCompactionSummaryPrefix) {
						summaryPrefix = true
					}
					return !summaryPrefix
				})
			}
			if summaryPrefix {
				shape.SummaryPrefixItems++
			}
		}
		if item.Get("type").String() == "function_call_output" && item.Get("output").String() == "[tool output was not recorded]" {
			shape.ToolOutputPlaceholderItems++
		}
	}
	switch {
	case input.IsArray():
		shape.InputKind = "array"
		input.ForEach(func(_, item gjson.Result) bool {
			inspect(item)
			return true
		})
	case input.IsObject():
		shape.InputKind = "object"
		inspect(input)
	case input.Type == gjson.String:
		shape.InputKind = "string"
	case input.Exists():
		shape.InputKind = "other"
	}
	switch {
	case shape.ProtocolTriggerCount > 0:
		shape.Mode = "protocol_trigger"
	case compactEndpoint:
		shape.Mode = "compact_endpoint"
	case metadataCompaction:
		shape.Mode = "metadata_only"
	case shape.CompactionItems > 0:
		shape.Mode = "history_only"
	}
	compaction := captureCompactionMetadata(root, headers)
	if metadataCompaction || compactEndpoint || shape.ProtocolTriggerCount > 0 || compaction.Header.State != "absent" || compaction.Body.State != "absent" {
		shape.CompactionMetadata = compaction
	}
	return shape
}

// Each ingress/attempt owns its body version. Share its parse only for these
// synchronous diagnostics; no parsed history is cached across body rewrites.
func diagnoseRequestProtocol(body []byte, headers http.Header, endpoint string) (*responsesInputDiagnostic, *toolProtocolDiagnostic) {
	valid := gjson.ValidBytes(body)
	projected := body
	if valid {
		projected = requestDiagnosticProjection(body)
	}
	root := gjson.ParseBytes(projected)
	var input *responsesInputDiagnostic
	if valid {
		input = diagnoseResponsesInputFromRoot(root, len(body), headers, endpoint)
	}
	return input, diagnoseToolProtocolFromRoot(root)
}

func (observer *TransportObserver) ResponsesInput(body []byte, headers http.Header, endpoint string) {
	observer.responsesInputBytes(body, headers, len(body))
}

func (observer *TransportObserver) responsesInputBytes(body []byte, headers http.Header, wireBytes int) {
	if observer == nil {
		return
	}
	if observer.minimal {
		observer.update(func(d *UpstreamTransportDiagnostic) {
			d.ResponsesInput = &responsesInputDiagnostic{Mode: "passthrough", JSONBytes: wireBytes}
		})
		return
	}
	// Detailed input/tool inventories duplicate ingress and adapter traversal.
	// Keep small execution metadata; validation and adaptation run separately.
	projected := outboundDiagnosticProjection(body)
	outbound := captureOutboundIdentityBody(projected)
	accessPrograms := captureAccessPrograms(projected)
	turnState := captureUsageOutboundTurnState(projected, headers)
	effort := diagnosticReasoningEffort(projected)
	observer.update(func(diagnostic *UpstreamTransportDiagnostic) {
		diagnostic.ResponsesInput = &responsesInputDiagnostic{Mode: "summary", JSONBytes: wireBytes}
		diagnostic.ReasoningEffort = effort
		diagnostic.AccessPrograms = accessPrograms
		diagnostic.RequestTurnState = turnState
	})
	observer.updateOutboundIdentity(func(identity *outboundIdentityDiagnostic) {
		identity.Body = outbound
	})
}
