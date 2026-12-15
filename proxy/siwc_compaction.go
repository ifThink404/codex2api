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

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

type siwcCompactionRequestKey struct{}

// This authorization supports threshold compaction on the regular Responses
// endpoint. The explicit downstream operation uses a bounded acknowledgement.
const swCompactionThreshold = 1000

func adaptSIWCExplicitCompaction(root map[string]json.RawMessage, input []json.RawMessage) ([]json.RawMessage, error) {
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
	found := false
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
		if found {
			return nil, siwcInvalid("context_management 包含重复的 compaction 规则")
		}
		found = true
		obj["compact_threshold"] = json.RawMessage(strconv.Itoa(swCompactionThreshold))
		rules[i] = marshalResponseObject(obj)
	}
	if !found {
		rule, _ := json.Marshal(map[string]any{"type": "compaction", "compact_threshold": swCompactionThreshold})
		rules = append(rules, rule)
	}
	root["context_management"] = marshalResponseArray(rules)
	root["tool_choice"] = json.RawMessage(`"none"`)
	root["text"] = json.RawMessage(`{"format":{"type":"json_schema","name":"compaction_ack","strict":true,"schema":{"type":"object","properties":{},"additionalProperties":false}}}`)
	root["reasoning"] = json.RawMessage(`{"effort":"low"}`)
	delete(root, "generate")
	return kept, nil
}

type siwcCompactionProjection struct {
	owner                 siwcWindowOwner
	scope                 string
	codec                 *database.DB
	tail                  map[int]json.RawMessage
	tailBytes, unretained int
	history               []byte
	pending               map[int]bool
	sequence              int64
	prefix                [][]byte
	done                  map[int][32]byte
	lastIndex             int
	lastItem              json.RawMessage
	lastBusiness          int
	maxIndex              int
	observer              *TransportObserver
	diagnostic            compactionResultDiagnostic
}

func newSIWCCompactionProjection(ctx context.Context) *siwcCompactionProjection {
	if compact, _ := ctx.Value(siwcCompactionRequestKey{}).(bool); !compact {
		return nil
	}
	return &siwcCompactionProjection{observer: UpstreamTransportObserver(ctx), done: make(map[int][32]byte), lastIndex: -1, lastBusiness: -1, maxIndex: -1, unretained: -1}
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
	if _, dup := responseObjectView(raw); dup {
		p.diagnostic.Reason = "invalid_output_item"
		return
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
		p.checkpoint(index, item)
	case "message":
		// Only the empty structured maintenance acknowledgement is disposable.
		parts := item.Get("content").Array()
		for _, part := range parts {
			if part.Get("type").Str == "refusal" {
				p.diagnostic.Reason = "refusal"
				return
			}
		}
		if siwcCompactionAck(item) {
			return
		}
		p.rememberBusiness(index, item)
	case "reasoning":
		// Reasoning produced for the maintenance acknowledgement is transient.
	default:
		p.rememberBusiness(index, item)
	}
}

// Count only protocol items. Snapshots never contain identities, ciphertext or output.
type compactionResultDiagnostic struct {
	RetainedTail        int    `json:"retained_tail,omitempty"`
	Reason              string `json:"reason,omitempty"`
	DoneCheckpoints     int    `json:"done_checkpoints"`
	TerminalCheckpoints int    `json:"terminal_checkpoints"`
}

func (p *siwcCompactionProjection) publishResult() {
	snapshot := p.diagnostic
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
	out, emit, err := p.projectOutput(data)
	if err != nil || !emit {
		return out, emit, err
	}
	out, err = p.numberEvent(out)
	return out, true, err
}

func (p *siwcCompactionProjection) numberEvent(data []byte) ([]byte, error) {
	out, err := sjson.SetBytes(data, "sequence_number", p.sequence)
	p.sequence++
	return out, err
}

func (p *siwcCompactionProjection) projectOutput(data []byte) ([]byte, bool, error) {
	kind := gjson.GetBytes(data, "type").String()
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
		return nil, false, nil
	}
	if kind == "response.output_item.added" {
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
	if kind == "response.completed" || kind == "response.incomplete" || kind == "response.failed" || kind == "response.created" || kind == "response.in_progress" {
		output := gjson.GetBytes(data, "response.output")
		if !output.IsArray() && kind != "response.completed" {
			return data, true, nil
		}
		kept := []byte(`[]`)
		if kind == "response.completed" {
			defer p.publishResult()
			// Only a real successful completion may replace the history. Usage
			// remains the upstream's actual usage, including its summary tokens.
			response := gjson.GetBytes(data, "response")
			sparse := (!output.Exists() || output.Type == gjson.Null) && p.lastIndex >= 0 && len(p.done) == p.maxIndex+1
			if response.Get("status").Str != "completed" || response.Get("error").IsObject() || (!output.IsArray() && !sparse) {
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
