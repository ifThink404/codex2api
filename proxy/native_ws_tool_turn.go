package proxy

import (
	"bytes"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/internal/jsonview"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// A live WS can return just tool results with store:false. Hold the pending
// turn on this socket only. It is never addressable by HTTP, another socket,
// Redis, a different account generation or a later frame.
const (
	nativeToolSlotKey = "native_ws_tool_slot"
	nativeToolTurnMax = 1 << 20
	nativeToolPoolMax = 32 << 20
	nativeToolWindow  = 90 * time.Second
)

var nativeToolPoolBytes atomic.Int64

type nativeToolTurn struct {
	owner, alias, model string
	binding             database.CodexTurnStateBinding
	items               []json.RawMessage
	results             map[string]string
	charge              int64
	expires             time.Time
}

type nativeToolSlot struct {
	mu         sync.Mutex
	generation uint64
	turn       *nativeToolTurn
	timer      *time.Timer
}

func nativeSocketSlot(c *gin.Context) *nativeToolSlot {
	value, _ := c.Get(nativeToolSlotKey)
	slot, _ := value.(*nativeToolSlot)
	return slot
}

// Exactly one frame may consume the preceding tool call. Invalidate unused
// context even when the next frame fails validation or starts a new task.
func (s *nativeToolSlot) version() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.generation
}
func (s *nativeToolSlot) expire(generation uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.generation == generation {
		s.releaseLocked()
	}
}
func (s *nativeToolSlot) releaseLocked() {
	if s.turn != nil {
		nativeToolPoolBytes.Add(-s.turn.charge)
		s.turn = nil
	}
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}
func (s *nativeToolSlot) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.releaseLocked()
}

func (s *nativeToolSlot) hold(turn *nativeToolTurn, limit int64, ttl time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.releaseLocked()
	if ttl <= 0 || turn.charge <= 0 || turn.charge > limit {
		return false
	}
	for {
		prev := nativeToolPoolBytes.Load()
		if prev > limit-turn.charge {
			return false
		}
		if nativeToolPoolBytes.CompareAndSwap(prev, prev+turn.charge) {
			break
		}
	}
	// Every item is a borrowed JSON view. Copy only the bounded conversation,
	// so a large tool schema, credentials or the whole HTTP body cannot be pinned.
	turn.items = cloneResponseContextItems(turn.items)
	turn.expires = time.Now().Add(ttl)
	s.turn = turn
	s.generation++
	seq := s.generation
	s.timer = time.AfterFunc(ttl, func() { s.expire(seq) })
	return true
}

func (s *nativeToolSlot) take() *nativeToolTurn {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.releaseLocked()
	if s.turn == nil || !time.Now().Before(s.turn.expires) {
		return nil
	}
	return s.turn
}

// Only validated, bounded JSON arrays enter the transient socket state.
func nativeToolItems(raw []byte, limit int) []json.RawMessage {
	if len(raw) > nativeToolTurnMax || responseJSONKind(raw) != '[' || !json.Valid(raw) || limit <= 0 {
		return nil
	}
	var items []json.RawMessage
	valid := true
	if !jsonview.Visit(borrowedJSONString(raw), func(_ string, v string, start int) bool {
		if len(items) >= limit || len(v) == 0 || v[0] != '{' {
			valid = false
			return false
		}
		items = append(items, raw[start:start+len(v):start+len(v)])
		return true
	}) || !valid {
		return nil
	}
	return items
}

func buildNativeToolTurn(input, terminal []byte, done []json.RawMessage, config responseCacheConfig) *nativeToolTurn {
	if len(done) == 0 || len(done) > 16 || len(input)+len(terminal) > nativeToolTurnMax || !json.Valid(terminal) {
		return nil
	}
	root, ok := responseReplayFields(terminal)
	if !ok || gjson.ParseBytes(root["type"]).Str != "response.completed" {
		return nil
	}
	fields, ok := responseReplayFields(root["response"])
	if !ok || gjson.ParseBytes(fields["status"]).Str != "completed" || gjson.ParseBytes(fields["id"]).Str == "" ||
		fields["error"] != nil && string(fields["error"]) != "null" ||
		fields["incomplete_details"] != nil && string(fields["incomplete_details"]) != "null" ||
		fields["store"] != nil && string(fields["store"]) != "false" {
		return nil
	}
	outputs := nativeToolItems(fields["output"], 16)
	if len(outputs) != len(done) {
		return nil
	}
	results := make(map[string]string)
	for i, raw := range outputs {
		if !bytes.Equal(raw, done[i]) {
			return nil
		}
		item, unique := responseReplayFields(raw)
		if !unique {
			return nil
		}
		kind := gjson.ParseBytes(item["type"]).Str
		switch kind {
		case "function_call", "custom_tool_call":
			call := gjson.ParseBytes(item["call_id"]).Str
			if call == "" || len(call) > 256 || results[call] != "" || gjson.ParseBytes(item["name"]).Str == "" ||
				gjson.ParseBytes(item["status"]).Str != "completed" {
				return nil
			}
			arg := "arguments"
			if kind == "custom_tool_call" {
				arg = "input"
			}
			if val := gjson.ParseBytes(item[arg]); val.Type != gjson.String || val.Str == "" || kind == "function_call" && (!json.Valid([]byte(val.Str)) || responseJSONKind([]byte(val.Str)) != '{') {
				return nil
			}
			results[call] = kind + "_output"
		case "reasoning":
			if len(item["encrypted_content"]) == 0 {
				return nil
			}
		case "message":
			if gjson.ParseBytes(item["role"]).Str != "assistant" || gjson.ParseBytes(item["status"]).Str != "completed" {
				return nil
			}
		default:
			return nil
		}
	}
	if len(results) == 0 {
		return nil
	}
	history := nativeToolItems(input, min(config.maxItems-len(outputs), 256))
	if len(history) == 0 {
		return nil
	}
	for _, raw := range history {
		if results[gjson.GetBytes(raw, "call_id").Str] != "" {
			return nil
		}
	}
	items := append(history, outputs...)
	size := responseContextLogicalBytes(items)
	if int64(len(input)+len(terminal)) > min(config.maxEntryBytes, config.reconstructMaxBytes) ||
		size > config.reconstructMaxBytes || !nativeReplayPairsComplete(items) {
		return nil
	}
	return &nativeToolTurn{items: items, results: results, charge: size + int64(64*len(items)+512*len(results)+1024)}
}

// A text-only response does not require another pass over the request.
func nativeToolOutputPending(out *responseOutputCollector) bool {
	if out == nil || out.overflow || out.sequence == 0 || out.sequence > 16 || out.bytes > nativeToolTurnMax || len(out.indexed) != out.sequence {
		return false
	}
	found := false
	for i := 0; i < out.sequence; i++ {
		item, ok := out.indexed[i]
		if !ok {
			return false
		}
		switch gjson.GetBytes(item.raw, "type").Str {
		case "function_call", "custom_tool_call":
			found = true
		case "reasoning", "message":
		default:
			return false
		}
	}
	return found
}

// This runs only after the final frame was successfully committed to the peer.
func rememberNativeToolTurn(c *gin.Context, body, terminal []byte, out *responseOutputCollector) {
	if len(body) == 0 || len(body) > nativeToolTurnMax || len(terminal) > nativeToolTurnMax ||
		!nativeToolOutputPending(out) {
		return
	}
	ctx := c.Request.Context()
	if !nativeCapabilityActiveForRequest(ctx) || !preserveEncryptedItems(ctx) || ctx.Err() != nil {
		return
	}
	s := protocolIdentitySession(ctx)
	slot := nativeSocketSlot(c)
	if s == nil || slot == nil || s.owner == "" || s.root == "" || !json.Valid(body) {
		return
	}
	request, ok := responseReplayFields(body)
	if !ok || string(request["store"]) != "false" || request["previous_response_id"] != nil || request["conversation"] != nil {
		return
	}
	alias := responseIDFromPayload(terminal)
	if alias == "" {
		return
	}
	s.mu.Lock()
	var binding database.CodexTurnStateBinding
	for _, record := range s.issued {
		if record.Kind == nativeResponseKind && record.Alias == alias && record.Scope == s.scope {
			binding = record.CodexTurnStateBinding
			break
		}
	}
	s.mu.Unlock()
	if binding.Kind != nativeResponseKind {
		return
	}
	respCache.mu.RLock()
	config := respCache.config
	respCache.mu.RUnlock()
	turn := buildNativeToolTurn(request["input"], terminal, out.Items(), config)
	if turn == nil {
		return
	}
	model := gjson.ParseBytes(request["model"]).Str
	if model == "" || len(model) > 256 {
		return
	}
	turn.owner, turn.alias, turn.binding, turn.model = s.owner, alias, binding, model
	slot.hold(turn, min(int64(nativeToolPoolMax), config.maxBytes), min(config.ttl, nativeToolWindow))
}

// The normal database ownership, generation, executor and account checks must
// have accepted the exact incoming alias before a socket lookup is allowed.
func (s *responseIdentitySession) takeNativeToolTurn(c *gin.Context, body []byte) ([]json.RawMessage, bool) {
	slot := nativeSocketSlot(c)
	if slot == nil || s == nil || s.incoming == nil || s.nativeReplayOwner == 0 || s.incoming.Kind != nativeResponseKind {
		return nil, false
	}
	turn := slot.take()
	if turn == nil || turn.alias != s.incoming.Alias {
		return nil, false
	}
	if turn.owner != s.owner || turn.binding != s.incoming.CodexTurnStateBinding ||
		!preserveEncryptedItems(c.Request.Context()) || !turn.accepts(body) {
		return nil, true
	}
	return turn.items, true
}

func (t *nativeToolTurn) accepts(body []byte) bool {
	if len(body) > nativeToolTurnMax || !json.Valid(body) {
		return false
	}
	root, ok := responseReplayFields(body)
	if !ok || string(root["store"]) != "false" || root["conversation"] != nil || gjson.ParseBytes(root["model"]).Str != t.model || gjson.ParseBytes(root["previous_response_id"]).Str != t.alias {
		return false
	}
	results := nativeToolItems(root["input"], len(t.results))
	if len(results) == 0 || len(results) != len(t.results) {
		return false
	}
	seen := map[string]bool{}
	for _, raw := range results {
		fields, ok := responseReplayFields(raw)
		if !ok {
			return false
		}
		call := gjson.ParseBytes(fields["call_id"]).Str
		if call == "" || seen[call] || t.results[call] == "" || gjson.ParseBytes(fields["type"]).Str != t.results[call] ||
			fields["output"] == nil || (responseJSONKind(fields["output"]) != '"' && responseJSONKind(fields["output"]) != '[') {
			return false
		}
		seen[call] = true
	}
	return true
}
