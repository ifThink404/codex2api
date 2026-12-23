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

// An explicit trigger requests one summary and ends the turn. A threshold
// instead lets inference continue after each checkpoint, which can put a
// synthetic assistant reply inside a later encrypted checkpoint. Never send
// both controls on one turn. Ordinary requests bypass this adapter entirely.
func adaptSIWCExplicitCompaction(root map[string]json.RawMessage, diag *siwcRequestAdaptation) error {
	if raw := root["instructions"]; len(raw) > 0 && string(raw) != "null" && responseJSONKind(raw) != '"' {
		return siwcInvalid("压缩请求的 instructions 必须为字符串或 null")
	}
	if raw := root["context_management"]; len(raw) > 0 && string(raw) != "null" {
		if responseJSONKind(raw) != '[' {
			return siwcInvalid("context_management 必须是规则数组")
		}
		rules := responseArrayView(raw)
		kept := rules[:0]
		removed := false
		for _, raw := range rules {
			if responseJSONKind(raw) != '{' {
				return siwcInvalid("context_management 规则必须是对象")
			}
			obj, dup := responseObjectView(raw)
			kind := gjson.ParseBytes(obj["type"])
			if dup || kind.Type != gjson.String {
				return siwcInvalid("context_management 规则格式无效")
			}
			if kind.Str != "compaction" {
				kept = append(kept, raw)
				continue
			}
			if removed {
				return siwcInvalid("context_management 包含重复的 compaction 规则")
			}
			// Retain validation for clients that send both control styles.
			value := gjson.ParseBytes(obj["compact_threshold"])
			if value.Type != gjson.Null && !(value.Type == gjson.String && strings.TrimSpace(value.Str) == "") {
				n, err := strconv.ParseInt(value.Raw, 10, 64)
				if value.Type != gjson.Number || err != nil || n < database.MinSIWCCompactionFallbackTokens {
					return siwcInvalid("context_management 的 compact_threshold 必须是至少 1000 的整数")
				}
			}
			removed = true
			diag.removedField("context_management.compaction")
		}
		if len(kept) == 0 {
			delete(root, "context_management")
		} else if removed {
			root["context_management"] = marshalResponseArray(kept)
		}
	} else {
		delete(root, "context_management")
	}
	// Retain the caller's tools, instructions and reasoning configuration
	// for cache affinity. Do not allow a forced tool or a prewarm to run.
	root["tool_choice"] = json.RawMessage(`"none"`)
	delete(root, "generate")
	diag.CompactionMode = "explicit_trigger"
	diag.CompactionControl = "compaction_trigger"
	return nil
}

type siwcCompactionProjection struct {
	lifecycleID string
	sequence    int64
	prefix      [][]byte
	done        map[int][32]byte
	checkpoint  json.RawMessage
	maxIndex    int
	summary     swCompactionOutputSummary
	observer    *TransportObserver
	acceptedAt  time.Time
	firstItemAt time.Time
	diagnostic  compactionResultDiagnostic
}

func newSIWCCompactionProjection(ctx context.Context) *siwcCompactionProjection {
	if compact, _ := ctx.Value(siwcCompactionRequestKey{}).(bool); !compact {
		return nil
	}
	p := &siwcCompactionProjection{
		observer: UpstreamTransportObserver(ctx), acceptedAt: time.Now(),
		done: make(map[int][32]byte), maxIndex: -1,
	}
	p.publishResult("waiting_for_checkpoint")
	return p
}

func swCompactionRefusal(item gjson.Result) bool {
	if item.Get("type").Str == "refusal" || item.Get("refusal").Type != gjson.Null {
		return true
	}
	if typ := item.Get("type").Str; typ == "message" || typ == "reasoning" {
		for _, part := range item.Get("content").Array() {
			if part.Get("type").Str == "refusal" || part.Get("refusal").Type != gjson.Null {
				return true
			}
		}
	}
	return false
}

// Only non-negative integer counts reported by the service are usable. In
// particular, never double count cached input, reasoning or image tokens.
func swUsageCount(usage gjson.Result, key string) int64 {
	v := usage.Get(key)
	if v.Type != gjson.Number {
		return 0
	}
	n, err := strconv.ParseInt(v.Raw, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func compactionItemFingerprint(raw []byte) ([32]byte, error) {
	var item map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&item); err != nil || item == nil {
		return [32]byte{}, errSIWCCompactionMissing
	}
	encoded, err := json.Marshal(item)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// SW may repeat the same item in response.completed, or leave output empty
// when a hosted tool was declared. Deduplicate by index and content. Never
// pick the last of several checkpoints or assume an intervening reply is safe.
func (p *siwcCompactionProjection) record(index int, item gjson.Result) {
	if p.diagnostic.Reason != "" {
		return
	}
	if index < 0 || index >= siwcHistoryMaxItems || !item.IsObject() {
		p.diagnostic.Reason = "invalid_output_item"
		return
	}
	raw := []byte(item.Raw)
	if !json.Valid(raw) {
		p.diagnostic.Reason = "invalid_output_item"
		return
	}
	if _, dup := responseObjectView(raw); dup {
		p.diagnostic.Reason = "ambiguous_output_item"
		return
	}
	if swCompactionRefusal(item) {
		p.diagnostic.Reason = "refusal"
		return
	}
	digest, err := compactionItemFingerprint(raw)
	if err != nil {
		p.diagnostic.Reason = "invalid_output_item"
		return
	}
	if prior, ok := p.done[index]; ok {
		if prior != digest {
			p.diagnostic.Reason = "conflicting_output_index"
		}
		return
	}
	p.done[index] = digest
	p.maxIndex = max(p.maxIndex, index)
	if kind := item.Get("type").Str; kind != "compaction" {
		p.summary.BlockedKind = swCompactionBlockedKind(kind)
		return
	}
	token, status := item.Get("encrypted_content"), item.Get("status")
	switch {
	case token.Type != gjson.String || strings.TrimSpace(token.Str) == "":
		p.diagnostic.Reason = "missing_encrypted_content"
	case database.IsGatewayCompactionState(token.Str) || strings.HasPrefix(token.Str, portableCompactionEnvelopePrefix):
		p.diagnostic.Reason = "gateway_checkpoint"
	case status.Exists() && status.Str != "completed":
		p.diagnostic.Reason = "unfinished_checkpoint"
	case p.checkpoint != nil:
		p.diagnostic.Reason = "multiple_checkpoints"
	default:
		p.checkpoint = raw
		p.firstItemAt = time.Now()
	}
}

// Publish bounded snapshots while waiting, including when the connection
// dies before a terminal event. Durations start at stream acceptance.
type compactionResultDiagnostic struct {
	Phase               string                     `json:"phase,omitempty"`
	FirstCheckpointMS   *int64                     `json:"first_checkpoint_ms,omitempty"`
	TerminalMS          *int64                     `json:"terminal_ms,omitempty"`
	Reason              string                     `json:"reason,omitempty"`
	DoneCheckpoints     int                        `json:"done_checkpoints"`
	TerminalCheckpoints int                        `json:"terminal_checkpoints"`
	UndeliveredInput    int64                      `json:"undelivered_input_tokens,omitempty"`
	UndeliveredOutput   int64                      `json:"undelivered_output_tokens,omitempty"`
	OutputSummary       *swCompactionOutputSummary `json:"output_summary,omitempty"`
}

// Count unique output indexes, not copies repeated in the terminal array.
// Do not expose user text, encrypted data, IDs, tool names or arbitrary kinds.
type swCompactionOutputSummary struct {
	Items       int    `json:"items"`
	BlockedKind string `json:"blocked_kind,omitempty"`
}

func swCompactionBlockedKind(kind string) string {
	switch kind {
	case "message":
		return "message"
	case "reasoning":
		return "reasoning"
	case "configuration_update":
		return "configuration_update"
	case "function_call", "custom_tool_call", "web_search_call", "tool_search_call", "computer_call":
		return "tool_call"
	default:
		return "other"
	}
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

func (p *siwcCompactionProjection) reject(reason string) error {
	if p.diagnostic.Reason == "" {
		p.diagnostic.Reason = reason
	}
	return errSIWCCompactionMissing
}

func (p *siwcCompactionProjection) project(data []byte) ([]byte, bool, error) {
	if p == nil {
		return data, true, nil
	}
	kind := gjson.GetBytes(data, "type").Str
	if siwcTerminal(kind) {
		// A rejected checkpoint is only diagnostic usage. Never expose a
		// partial, billable result or silently retry a consumed request.
		usage := gjson.GetBytes(data, "response.usage")
		if usage.IsObject() {
			if !gjson.Valid(usage.Raw) {
				return nil, false, p.reject("invalid_usage")
			}
			if _, dup := responseObjectView([]byte(usage.Raw)); dup {
				return nil, false, p.reject("ambiguous_usage")
			}
		}
		p.diagnostic.UndeliveredInput = swUsageCount(usage, "input_tokens")
		p.diagnostic.UndeliveredOutput = swUsageCount(usage, "output_tokens")
	}
	switch kind {
	case "response.failed", "error", "response.error", "response.canceled", "response.cancelled":
		p.publishResult("failed")
	case "response.incomplete":
		if p.diagnostic.Reason == "" {
			switch gjson.GetBytes(data, "response.incomplete_details.reason").Str {
			case "max_output_tokens":
				p.diagnostic.Reason = "output_limit"
			case "max_messages":
				p.diagnostic.Reason = "message_limit"
			default:
				p.diagnostic.Reason = "incomplete"
			}
		}
		p.publishResult("incomplete")
		return nil, false, errSIWCCompactionMissing
	case "response.created", "response.in_progress", "response.queued", "response.completed":
		if kind == "response.completed" {
			defer p.publishResult("completed")
		}
		if id := gjson.GetBytes(data, "response.id").Str; id != "" {
			if p.lifecycleID != "" && p.lifecycleID != id {
				return nil, false, p.reject("conflicting_response_id")
			}
			p.lifecycleID = id
		}
	case "response.refusal.delta", "response.refusal.done":
		p.diagnostic.Reason = "refusal"
		return nil, false, nil
	case "response.content_part.added", "response.content_part.done":
		if gjson.GetBytes(data, "part.type").Str == "refusal" {
			p.diagnostic.Reason = "refusal"
		}
		return nil, false, nil
	case "response.output_item.added", "response.output_item.done":
		item := gjson.GetBytes(data, "item")
		done := kind == "response.output_item.done"
		if done && item.Get("type").Str == "compaction" {
			p.diagnostic.DoneCheckpoints++
		}
		index, err := strconv.Atoi(gjson.GetBytes(data, "output_index").Raw)
		if err != nil || index < 0 || index >= siwcHistoryMaxItems {
			p.diagnostic.Reason = "invalid_output_index"
		} else if done {
			p.record(index, item)
		} else {
			p.maxIndex = max(p.maxIndex, index)
			if swCompactionRefusal(item) {
				p.diagnostic.Reason = "refusal"
			} else if item.Get("type").Str != "compaction" {
				p.diagnostic.Reason = "unexpected_output"
			}
		}
		if p.checkpoint != nil || p.diagnostic.Reason != "" {
			p.publishResult("waiting_for_terminal")
		}
		return nil, false, nil
	default:
		if gjson.GetBytes(data, "output_index").Exists() || strings.HasPrefix(kind, "response.output_text.") ||
			strings.HasPrefix(kind, "response.function_call_arguments.") || strings.HasPrefix(kind, "response.reasoning") {
			return nil, false, nil
		}
	}
	var err error
	if kind == "response.completed" {
		data, err = p.complete(data)
		if err != nil {
			return nil, false, err
		}
	} else if gjson.GetBytes(data, "response.output").Exists() {
		data, err = sjson.SetRawBytes(data, "response.output", []byte("[]"))
		if err != nil {
			return nil, false, err
		}
	}
	// Keep history and non-terminal usage out of lifecycle echoes.
	for _, path := range []string{"response.input", "response.output_text", "response.usage"} {
		if path == "response.usage" && kind == "response.completed" {
			continue
		}
		if gjson.GetBytes(data, path).Exists() {
			data, err = sjson.DeleteBytes(data, path)
			if err != nil {
				return nil, false, err
			}
		}
	}
	out, err := p.numberEvent(data)
	return out, true, err
}

func (p *siwcCompactionProjection) numberEvent(data []byte) ([]byte, error) {
	out, err := sjson.SetBytes(data, "sequence_number", p.sequence)
	p.sequence++
	return out, err
}

func (p *siwcCompactionProjection) complete(data []byte) ([]byte, error) {
	if !json.Valid(data) || responseJSONKind(data) != '{' {
		return nil, p.reject("invalid_terminal_output")
	}
	envelope, duplicate := responseObjectView(data)
	if duplicate || responseJSONKind(envelope["response"]) != '{' {
		return nil, p.reject("invalid_terminal_output")
	}
	fields, dup := responseObjectView(envelope["response"])
	response := gjson.Parse(borrowedJSONString(envelope["response"]))
	// Some sever upstreams omit the terminal array after a complete done
	// event. Never accept a missing item, a gap, or an unrelated suffix.
	outputKind := responseJSONKind(fields["output"])
	sparse := (!response.Get("output").Exists() || bytes.Equal(fields["output"], []byte("null"))) && p.checkpoint != nil
	if dup || response.Get("status").Str != "completed" || response.Get("error").Type != gjson.Null || response.Get("incomplete_details").Type != gjson.Null || (outputKind != '[' && !sparse) {
		return nil, p.reject("invalid_terminal_output")
	}
	if response.Get("refusal").Type != gjson.Null {
		return nil, p.reject("refusal")
	}
	var output []json.RawMessage
	if !sparse {
		output = responseArrayView(fields["output"])
	}
	for i, item := range output {
		parsed := gjson.Parse(borrowedJSONString(item))
		if parsed.Get("type").Str == "compaction" {
			p.diagnostic.TerminalCheckpoints++
		}
		p.record(i, parsed)
	}
	switch {
	case p.diagnostic.Reason != "" || p.checkpoint == nil:
		return nil, p.reject("no_checkpoint")
	case len(p.done) != p.maxIndex+1:
		return nil, p.reject("output_index_gap")
	case len(p.done) != 1 || p.summary.BlockedKind != "":
		return nil, p.reject("unexpected_output")
	}
	p.diagnostic.UndeliveredInput, p.diagnostic.UndeliveredOutput = 0, 0
	for _, eventType := range []string{"response.output_item.added", "response.output_item.done"} {
		frame, err := p.numberEvent([]byte(`{"type":"` + eventType + `","output_index":0,"item":` + string(p.checkpoint) + `}`))
		if err != nil {
			return nil, err
		}
		p.prefix = append(p.prefix, frame)
	}
	kept := append(append([]byte{'['}, p.checkpoint...), ']')
	return sjson.SetRawBytes(data, "response.output", kept)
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

// A terminal response with no installable checkpoint consumed the request.
// Replaying that same history is not a transport recovery.
var errSIWCCompactionMissing = BlockTransportReplay(&Error{
	HTTPStatus: http.StatusBadGateway, Type: ErrorTypeUpstreamError,
	Code: "siwc_compaction_missing", Message: "上游未返回有效的压缩结果，未完成上下文压缩。请保留完整历史，避免原样重试。",
})
