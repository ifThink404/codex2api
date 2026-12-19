package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

type siwcCompactionRequestKey struct{}

// Respect a client rule on the explicit maintenance turn. The account
// adapter leaves ordinary inference and its own context policy untouched.
func adaptSIWCExplicitCompaction(ctx context.Context, root map[string]json.RawMessage, input []json.RawMessage, diag *siwcRequestAdaptation) ([]json.RawMessage, error) {
	kept := make([]json.RawMessage, 0, len(input))
	for _, item := range input {
		if !isDirectCompactionTrigger(gjson.ParseBytes(item)) {
			kept = append(kept, item)
		}
	}
	var rules []json.RawMessage
	if raw := root["context_management"]; len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &rules); err != nil {
			return nil, siwcInvalid("context_management 必须是规则数组")
		}
	}
	ruleIndex := -1
	var rule map[string]json.RawMessage
	for i, raw := range rules {
		if responseJSONKind(raw) != '{' {
			return nil, siwcInvalid("context_management 规则必须是对象")
		}
		obj, dup := responseObjectView(raw)
		if obj == nil || dup || gjson.ParseBytes(obj["type"]).Type != gjson.String {
			return nil, siwcInvalid("context_management 规则格式无效")
		}
		if gjson.ParseBytes(obj["type"]).Str != "compaction" {
			continue
		}
		if ruleIndex >= 0 {
			return nil, siwcInvalid("context_management 包含重复的 compaction 规则")
		}
		ruleIndex, rule = i, obj
	}
	if ruleIndex < 0 {
		ruleIndex = len(rules)
		rules = append(rules, nil)
		rule = map[string]json.RawMessage{"type": json.RawMessage(`"compaction"`)}
	}
	if err := normalizeSWCompactionThreshold(ctx, rule, diag); err != nil {
		return nil, err
	}
	rules[ruleIndex] = marshalResponseObject(rule)
	root["context_management"] = marshalResponseArray(rules)
	root["tool_choice"] = json.RawMessage(`"none"`)
	delete(root, "text")
	root["reasoning"] = json.RawMessage(swCompactionReasoning)
	delete(root, "generate")
	return kept, nil
}

type siwcCompactionProjection struct {
	isolated, corrected             bool
	ackName, lifecycleID, attemptID string
	lastFinal                       int
	summary                         swCompactionOutputSummary
	acceptedAt, firstItemAt         time.Time
	owner                           siwcWindowOwner
	scope                           string
	codec                           *database.DB
	tail                            map[int]json.RawMessage
	tailBytes, unretained           int
	history                         []byte
	pending                         map[int]bool
	sequence                        int64
	prefix                          [][]byte
	done                            map[int][32]byte
	lastIndex                       int
	lastItem                        json.RawMessage
	lastBusiness                    int
	maxIndex                        int
	observer                        *TransportObserver
	diagnostic                      compactionResultDiagnostic
}

func newSIWCCompactionProjection(ctx context.Context) *siwcCompactionProjection {
	if compact, _ := ctx.Value(siwcCompactionRequestKey{}).(bool); !compact {
		return nil
	}
	p := &siwcCompactionProjection{
		observer: UpstreamTransportObserver(ctx), acceptedAt: time.Now(),
		done: make(map[int][32]byte), lastIndex: -1, lastBusiness: -1, lastFinal: -1, maxIndex: -1, unretained: -1,
	}
	p.publishResult("waiting_for_checkpoint")
	return p
}

func compactionItemFingerprint(raw []byte) ([32]byte, error) {
	var item map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&item); err != nil || item == nil {
		return [32]byte{}, siwcCompactionResultMissing()
	}
	encoded, err := json.Marshal(item)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

func (p *siwcCompactionProjection) record(index int, item gjson.Result) {
	if p.diagnostic.Reason != "" {
		return
	}
	if index < 0 || index >= siwcHistoryMaxItems || !item.IsObject() {
		p.diagnostic.Reason = "invalid_output_item"
		return
	}
	raw := []byte(item.Raw)
	if !gjson.ValidBytes(raw) {
		p.diagnostic.Reason = "invalid_output_item"
		return
	}
	fields, dup := responseObjectView(raw)
	if dup {
		p.diagnostic.Reason = "invalid_output_item"
		return
	}
	if swCompactionRefusal(item) {
		p.diagnostic.Reason = "refusal"
		return
	}
	// Check every copy before fingerprint deduplication. Only an exact,
	// completed, empty call belonging to this request can be discarded.
	private := p.isolated && item.Get("type").Str == "function_call" && item.Get("name").Str == p.ackName
	if private && !swValidCompactionAck(item, fields) {
		p.diagnostic.Reason = "invalid_maintenance_ack"
		return
	}
	// A digest can normalize away duplicate nested fields. Inspect the
	// original event and its terminal copy before deduplication.
	if p.isolated && item.Get("type").Str == "configuration_update" && !swMaintenanceEffortEcho(fields) {
		// A later checkpoint can cover this item. It is never a disposable
		// control after that checkpoint, or evidence for a safe retry.
		p.lastBusiness = max(p.lastBusiness, index)
		p.unretained = max(p.unretained, index)
	}
	delete(p.pending, index)
	fingerprint, err := compactionItemFingerprint(raw)
	if err != nil {
		p.diagnostic.Reason = "invalid_output_item"
		return
	}
	if digest, ok := p.done[index]; ok {
		if digest != fingerprint {
			p.diagnostic.Reason = "conflicting_output_index"
		}
		return
	}
	p.done[index] = fingerprint
	p.maxIndex = max(index, p.maxIndex)
	if private {
		p.lastFinal = max(index, p.lastFinal)
		p.summary.FunctionAcks++
		if p.summary.FunctionAcks > 1 {
			p.diagnostic.Reason = "multiple_maintenance_acks"
		}
		return
	}
	switch item.Get("type").Str {
	case "compaction":
		token := item.Get("encrypted_content")
		status := item.Get("status")
		switch {
		case token.Type != gjson.String || strings.TrimSpace(token.Str) == "":
			p.diagnostic.Reason = "missing_encrypted_content"
		case database.IsGatewayCompactionState(token.Str) || strings.HasPrefix(token.Str, portableCompactionEnvelopePrefix):
			p.diagnostic.Reason = "gateway_checkpoint"
		case status.Exists() && status.Str != "completed":
			p.diagnostic.Reason = "unfinished_checkpoint"
		}
		if p.diagnostic.Reason != "" {
			return
		}
		if p.firstItemAt.IsZero() {
			p.firstItemAt = time.Now()
		}
		p.checkpoint(index, item)
	case "configuration_update":
		if !p.isolated {
			p.rememberBusiness(index, item)
		}
	case "message":
		if siwcCompactionAck(item) {
			p.summary.FinalAcks++
			p.lastFinal = max(index, p.lastFinal)
			return
		}
		// Preserve sever's encrypted suffix, including completed assistant
		// text. A plain answer is never proof of a private acknowledgement.
		p.rememberBusiness(index, item)
	case "reasoning":
		if status := item.Get("status"); (status.Type != gjson.Null && status.Str != "completed") ||
			item.Get("error").Type != gjson.Null || item.Get("tool_calls").Type != gjson.Null {
			p.diagnostic.Reason = "invalid_reasoning"
			return
		}
		p.summary.Reasoning++
	default:
		p.rememberBusiness(index, item)
	}
}

// Publish bounded snapshots while waiting, including when the connection
// dies before a terminal event. Durations start at stream acceptance.
type compactionResultDiagnostic struct {
	RetainedTail         int                        `json:"retained_tail,omitempty"`
	Phase                string                     `json:"phase,omitempty"`
	FirstCheckpointMS    *int64                     `json:"first_checkpoint_ms,omitempty"`
	TerminalMS           *int64                     `json:"terminal_ms,omitempty"`
	Reason               string                     `json:"reason,omitempty"`
	DoneCheckpoints      int                        `json:"done_checkpoints"`
	TerminalCheckpoints  int                        `json:"terminal_checkpoints"`
	UndeliveredInput     int64                      `json:"undelivered_input_tokens,omitempty"`
	UndeliveredOutput    int64                      `json:"undelivered_output_tokens,omitempty"`
	CorrectionInput      int64                      `json:"correction_input_tokens,omitempty"`
	CorrectionOutput     int64                      `json:"correction_output_tokens,omitempty"`
	MessageLimitRecovery bool                       `json:"message_limit_recovery,omitempty"`
	OutputSummary        *swCompactionOutputSummary `json:"output_summary,omitempty"`
}

// Counts, never tool names or ciphertext. Echoes appearing in both
// item.done and the final array are counted once per index.
type swCompactionOutputSummary struct {
	Items        int `json:"items"`
	Reasoning    int `json:"reasoning"`
	FinalAcks    int `json:"final_acks"`
	FunctionAcks int `json:"function_acks,omitempty"`
}

func (p *siwcCompactionProjection) publishResult(phase string) {
	if p.observer == nil {
		return
	}
	snapshot := p.diagnostic
	snapshot.Phase = phase
	if len(p.done) != 0 {
		stats := p.summary
		stats.Items = len(p.done)
		snapshot.OutputSummary = &stats
	}
	if !p.firstItemAt.IsZero() {
		ms := p.firstItemAt.Sub(p.acceptedAt).Milliseconds()
		snapshot.FirstCheckpointMS = &ms
	}
	switch phase {
	case "completed", "failed", "incomplete":
		ms := time.Since(p.acceptedAt).Milliseconds()
		snapshot.TerminalMS = &ms
		if phase == "completed" && snapshot.Reason != "" {
			snapshot.Phase = "rejected"
		}
	}
	p.observer.update(func(d *UpstreamTransportDiagnostic) { d.CompactionResult = &snapshot })
}

func (p *siwcCompactionProjection) missing(reason string) ([]byte, bool, error) {
	if p.diagnostic.Reason == "" {
		p.diagnostic.Reason = reason
	}
	return nil, false, siwcCompactionResultMissing()
}

func (p *siwcCompactionProjection) project(data []byte) ([]byte, bool, error) {
	if p == nil {
		return data, true, nil
	}
	kind := responseEventType(data)
	if kind == "response.completed" {
		// Report completion only after validating and cleaning both the
		// public result and the owner-bound history event.
		defer p.publishResult("completed")
	}
	if p.isolated {
		switch kind {
		case "response.created", "response.queued", "response.in_progress", "response.completed", "response.incomplete":
			if id := gjson.GetBytes(data, "response.id").Str; id != "" {
				if p.attemptID != "" && p.attemptID != id {
					return p.missing("conflicting_response_id")
				}
				p.attemptID = id
			}
			if !siwcTerminal(kind) {
				if p.corrected && p.lifecycleID != "" {
					return nil, false, nil
				}
				p.lifecycleID = p.attemptID
			}
		case "codex.response.metadata", "response.metadata", "codex.rate_limits":
			if p.corrected {
				return nil, false, nil
			}
		}
	}
	out, emit, err := p.projectOutput(kind, data)
	if err != nil || !emit {
		return out, emit, err
	}
	if p.isolated {
		out, err = p.cleanLifecycle(out)
		if err != nil {
			p.prefix, p.history = nil, nil
			return p.missing("invalid_maintenance_echo")
		}
		if p.history != nil {
			// sealWindow builds an unwrapped, owner-only event. Use the same
			// lifecycle ID and never cache a hidden control or its arguments.
			p.history, err = p.cleanLifecycle(p.history)
			if err != nil {
				p.prefix, p.history = nil, nil
				return p.missing("invalid_maintenance_echo")
			}
		}
	}
	out, err = p.numberEvent(out)
	if err == nil && kind == "response.completed" {
		p.diagnostic.UndeliveredInput, p.diagnostic.UndeliveredOutput = 0, 0
	}
	return out, true, err
}

func (p *siwcCompactionProjection) numberEvent(data []byte) ([]byte, error) {
	out, err := sjson.SetBytes(data, "sequence_number", p.sequence)
	p.sequence++
	return out, err
}

func (p *siwcCompactionProjection) projectOutput(kind string, data []byte) ([]byte, bool, error) {
	if p.isolated && siwcTerminal(kind) {
		// Diagnostic metadata only. A failed maintenance turn must never look
		// like a completed, billable inference on either downstream transport.
		usage := gjson.GetBytes(data, "response.usage")
		if usage.IsObject() && gjson.Valid(usage.Raw) {
			if _, dup := responseObjectView([]byte(usage.Raw)); dup {
				return p.missing("ambiguous_usage")
			}
		}
		if n, ok := swUsageCount(usage, "input_tokens"); ok {
			p.diagnostic.UndeliveredInput = n
		}
		if n, ok := swUsageCount(usage, "output_tokens"); ok {
			p.diagnostic.UndeliveredOutput = n
		}
	}
	switch kind {
	case "response.failed", "error", "response.error":
		p.publishResult("failed")
	case "response.incomplete":
		if p.isolated && p.diagnostic.Reason == "" {
			switch gjson.GetBytes(data, "response.incomplete_details.reason").Str {
			case "max_output_tokens":
				p.diagnostic.Reason = "output_limit"
			case "max_messages":
				p.recordMessageLimit(data)
			default:
				p.diagnostic.Reason = "incomplete"
			}
		}
		p.publishResult("incomplete")
		// No checkpoint was delivered. Do not forward a billable partial
		// response to Responses clients or to the downstream usage collector.
		if p.isolated {
			return nil, false, siwcCompactionResultMissing()
		}
	case "response.function_call_arguments.delta", "response.function_call_arguments.done":
		return nil, false, nil
	case "response.refusal.delta", "response.refusal.done":
		// Some upstreams omit all items from response.completed. Never let
		// an empty acknowledgement mask a refusal already seen on the wire.
		if p.diagnostic.Reason == "" {
			p.diagnostic.Reason = "refusal"
		}
		return nil, false, nil
	case "response.content_part.added", "response.content_part.done":
		if p.diagnostic.Reason == "" && gjson.GetBytes(data, "part.type").Str == "refusal" {
			p.diagnostic.Reason = "refusal"
		}
		return nil, false, nil
	}
	if kind == "response.output_item.done" {
		item := gjson.GetBytes(data, "item")
		if item.Get("type").Str == "compaction" {
			p.diagnostic.DoneCheckpoints++
		}
		index, err := strconv.Atoi(gjson.GetBytes(data, "output_index").Raw)
		if err != nil {
			if p.diagnostic.Reason == "" {
				p.diagnostic.Reason = "invalid_output_index"
			}
		} else {
			p.record(index, item)
		}
		if p.lastIndex >= 0 || p.diagnostic.Reason != "" {
			p.publishResult("waiting_for_terminal")
		}
		return nil, false, nil
	}
	if kind == "response.output_item.added" {
		if p.diagnostic.Reason == "" && swCompactionRefusal(gjson.GetBytes(data, "item")) {
			p.diagnostic.Reason = "refusal"
		}
		idx, err := strconv.Atoi(gjson.GetBytes(data, "output_index").Raw)
		if err == nil && idx >= 0 && idx < siwcHistoryMaxItems {
			if _, done := p.done[idx]; !done {
				if p.pending == nil {
					p.pending = make(map[int]bool)
				}
				p.pending[idx] = true
			}
		} else if p.diagnostic.Reason == "" {
			p.diagnostic.Reason = "invalid_output_index"
		}
		// The client counts done events, not just response.output. Do not
		// publish partial summaries, reasoning, or tools as checkpoint items.
		return nil, false, nil
	}
	if kind == "response.completed" || kind == "response.incomplete" || kind == "response.failed" || kind == "response.created" || kind == "response.in_progress" || kind == "response.queued" {
		output := gjson.GetBytes(data, "response.output")
		if !output.IsArray() && kind != "response.completed" {
			return data, true, nil
		}
		kept := []byte(`[]`)
		if kind == "response.completed" {
			// Only a real successful completion may replace the history. Usage
			// remains the upstream's actual usage, including its summary tokens.
			response := gjson.GetBytes(data, "response")
			sparse := (!output.Exists() || output.Type == gjson.Null) && p.lastIndex >= 0 && len(p.done) == p.maxIndex+1
			if !gjson.ValidBytes(data) || response.Get("status").Str != "completed" || response.Get("error").Type != gjson.Null ||
				response.Get("incomplete_details").Type != gjson.Null || (!output.IsArray() && !sparse) {
				return p.missing("invalid_terminal_output")
			}
			if response.Get("refusal").Type != gjson.Null {
				return p.missing("refusal")
			}
			if _, dup := responseObjectView(data); dup {
				return p.missing("invalid_terminal_output")
			}
			if _, dup := responseObjectView([]byte(response.Raw)); dup {
				return p.missing("invalid_terminal_output")
			}
			for i, item := range output.Array() {
				if item.Get("type").Str == "compaction" {
					p.diagnostic.TerminalCheckpoints++
				}
				p.record(i, item)
			}
			if p.diagnostic.Reason != "" || p.lastIndex < 0 {
				return p.missing("no_checkpoint")
			}
			if len(p.pending) > 0 {
				return p.missing("unfinished_output_item")
			}
			for i := p.lastIndex + 1; i <= p.maxIndex; i++ {
				if _, ok := p.done[i]; !ok {
					return p.missing("output_index_gap")
				}
			}
			item := p.lastItem
			if p.lastBusiness > p.lastIndex {
				var sealed bool
				item, sealed = p.sealWindow(data)
				if !sealed {
					return p.missing("business_output_after_checkpoint")
				}
			}
			kept = append(append([]byte{'['}, item...), ']')
			for _, eventType := range []string{"response.output_item.added", "response.output_item.done"} {
				frame, err := p.numberEvent([]byte(`{"type":"` + eventType + `","output_index":0,"item":` + string(item) + `}`))
				if err != nil {
					return nil, false, err
				}
				p.prefix = append(p.prefix, frame)
			}
		}
		out, err := sjson.SetRawBytes(data, "response.output", kept)
		return out, true, err
	}
	// Lifecycle, metadata and errors keep their ordinary handling. All content
	// deltas (including tool arguments) belong to the suppressed inference.
	if gjson.GetBytes(data, "output_index").Exists() || strings.HasPrefix(kind, "response.output_text.") || strings.HasPrefix(kind, "response.reasoning") {
		return nil, false, nil
	}
	return data, true, nil
}

// Emit the selected lifecycle once, immediately before the successful terminal.
// This shares the ordinary public-event privacy boundary on both transports.
func (p *siwcCompactionProjection) writePrefix(ctx context.Context, account *auth.Account, writer io.Writer) error {
	if p == nil || len(p.prefix) == 0 {
		return nil
	}
	defer func() { p.prefix = nil }()
	for _, frame := range p.prefix {
		public, err := siwcPublicEvent(ctx, account, frame)
		if err != nil {
			return err
		}
		if _, err := writer.Write(siwcSSEFrame(gjson.GetBytes(public, "type").String(), public)); err != nil {
			return err
		}
	}
	return nil
}

// The SIWC endpoint is Responses for both inference and explicit compaction.
// Use the same credential, owner, agent, session and configured transport. The
// dedicated downstream endpoint only changes how the real SSE result is read.
func executeSIWCCompactRequest(ctx context.Context, account *auth.Account, body []byte, proxy string) (*http.Response, error) {
	resp, err := ExecuteSIWCRequest(ctx, account, appendCompactionTriggerToResponsesBody(body), proxy)
	if err != nil || resp == nil || resp.StatusCode != http.StatusOK {
		return resp, err
	}
	return aggregateSIWCResponse(resp, true)
}

// Return the most recent usable compaction item. Its opaque contents summarize
// preceding history; replay starts here instead of executing the old trigger
// again. Never inspect nested tool data or alter encrypted_content.
func siwcCompactionOutputStart(output gjson.Result) int {
	if !output.IsArray() {
		return -1
	}
	last := -1
	output.ForEach(func(index, item gjson.Result) bool {
		if item.Get("type").String() == "compaction" {
			encrypted := item.Get("encrypted_content")
			if encrypted.Type == gjson.String && encrypted.String() != "" {
				last = int(index.Int())
			}
		}
		return true
	})
	return last
}

func siwcCompactionResultMissing() error {
	return BlockTransportReplay(&Error{HTTPStatus: http.StatusBadGateway, Type: ErrorTypeUpstreamError, Code: "siwc_compaction_missing", Message: "上游未返回有效的压缩结果，未完成上下文压缩。请保留完整历史，避免原样重试。"})
}
