package proxy

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const maxCompactionTailItems = 128

type siwcWindowOwner struct {
	AccountID    int64  `json:"account"`
	Credential   string `json:"credential"`
	Registration string `json:"registration,omitempty"`
}
type siwcWindowOwnerKey struct{}
type siwcCompactedWindow struct {
	siwcWindowOwner
	Items []json.RawMessage `json:"items"`
}
type siwcWindowCodec interface {
	OpenCompactionWindow(string, string) ([]byte, error)
}

// An explicit compaction must still look like exactly one encrypted item to
// clients. The public item contains a reversible, caller-authenticated window
// only when a genuine checkpoint was followed by meaningful, completed output.
// Keep the unwrapped window in the ordinary same-credential response cache.
func (p *siwcCompactionProjection) bindWindow(ctx context.Context, accountID int64, credential string) {
	if p == nil {
		return
	}
	b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if b == nil || b.compactionDB == nil || b.owner == "" || b.owner == "anon" || strings.HasPrefix(b.owner, "anonymous") || accountID <= 0 || credential == "" {
		return
	}
	p.codec, p.scope = b.compactionDB, b.owner
	p.owner = siwcWindowOwner{AccountID: accountID, Credential: credential}
	if l := auth.SIWCAgentFromContext(ctx); l != nil {
		p.owner.Registration = l.RegistrationID
	}
}

func (p *siwcCompactionProjection) historyEvent(public []byte) []byte {
	if p != nil && p.history != nil {
		return p.history
	}
	return public
}

func (p *siwcCompactionProjection) rememberBusiness(index int, item gjson.Result) {
	p.lastBusiness = max(index, p.lastBusiness)
	if index <= p.lastIndex || p.codec == nil {
		return
	}
	if len(p.tail) >= maxCompactionTailItems || len(item.Raw) > database.GatewayCompactionMaxWindow-p.tailBytes {
		p.unretained = max(index, p.unretained)
		return
	}
	if p.tail == nil {
		p.tail = make(map[int]json.RawMessage)
	}
	p.tail[index] = json.RawMessage(item.Raw)
	p.tailBytes += len(item.Raw)
}

func (p *siwcCompactionProjection) checkpoint(index int, item gjson.Result) {
	if index <= p.lastIndex {
		return
	}
	p.lastIndex = index
	p.lastItem = json.RawMessage(item.Raw)
	for i, raw := range p.tail {
		if i <= index {
			p.tailBytes -= len(raw)
			delete(p.tail, i)
		}
	}
}

// The maintenance instruction asks for exactly {}. Only an empty object with
// no other semantic parts, annotations, refusal or unfinished status is an ack.
func siwcCompactionAck(item gjson.Result) bool {
	if item.Get("role").Str != "assistant" || item.Get("refusal").Exists() || item.Get("encrypted_content").Exists() {
		return false
	}
	if status := item.Get("status"); status.Exists() && status.Str != "completed" {
		return false
	}
	content := item.Get("content")
	var text strings.Builder
	if content.Type == gjson.String {
		if len(content.Str) > 1024 {
			return false
		}
		text.WriteString(content.Str)
	} else if content.IsArray() {
		for _, part := range content.Array() {
			value := part.Get("text")
			if part.Get("type").Str != "output_text" || value.Type != gjson.String || text.Len()+len(value.Str) > 1024 ||
				part.Get("refusal").Exists() || part.Get("encrypted_content").Exists() {
				return false
			}
			if ann := part.Get("annotations"); ann.Exists() && (!ann.IsArray() || len(ann.Array()) != 0) {
				return false
			}
			text.WriteString(value.Str)
		}
	} else {
		return false
	}
	var ack map[string]json.RawMessage
	return json.Unmarshal([]byte(text.String()), &ack) == nil && ack != nil && len(ack) == 0
}

// No unpaired instruction may become a new tool invocation. Only completed
// assistant text and self-contained call/result pairs are portable here.
func validSIWCCompactionTail(items []json.RawMessage) bool {
	if len(items) == 0 || len(items) > maxCompactionTailItems {
		return false
	}
	calls := make(map[string]string)
	for _, raw := range items {
		if !gjson.ValidBytes(raw) || responseJSONKind(raw) != '{' {
			return false
		}
		if _, dup := responseObjectView(raw); dup {
			return false
		}
		item := gjson.Parse(borrowedJSONString(raw))
		if status := item.Get("status"); status.Exists() && status.Str != "completed" {
			return false
		}
		if item.Get("refusal").Exists() || item.Get("encrypted_content").Exists() || item.Get("encrypted_function_args").Exists() {
			return false
		}
		kind := item.Get("type").Str
		switch kind {
		case "message":
			if item.Get("role").Str != "assistant" {
				return false
			}
			content := item.Get("content")
			if !content.IsArray() || len(content.Array()) == 0 {
				return false
			}
			for _, part := range content.Array() {
				if part.Get("type").Str != "output_text" || part.Get("text").Type != gjson.String || part.Get("refusal").Exists() || part.Get("encrypted_content").Exists() {
					return false
				}
			}
		case "function_call", "custom_tool_call":
			id := item.Get("call_id").Str
			if _, ok := calls[id]; ok || id == "" || item.Get("name").Str == "" {
				return false
			}
			if kind == "function_call" {
				args := item.Get("arguments")
				if args.Type != gjson.String || !gjson.Valid(args.Str) {
					return false
				}
			} else if item.Get("input").Type != gjson.String {
				return false
			}
			calls[id] = kind + "_output"
		case "function_call_output", "custom_tool_call_output":
			id := item.Get("call_id").Str
			if calls[id] != kind || item.Get("output").Type != gjson.String {
				return false
			}
			calls[id] = ""
		default:
			return false
		}
	}
	for _, left := range calls {
		if left != "" {
			return false
		}
	}
	return true
}

func (p *siwcCompactionProjection) sealWindow(terminal []byte) (json.RawMessage, bool) {
	if p.codec == nil || p.unretained > p.lastIndex || len(p.lastItem)+p.tailBytes > database.GatewayCompactionMaxWindow {
		return nil, false
	}
	items := make([]json.RawMessage, 1, 1+len(p.tail))
	items[0] = p.lastItem
	for i := p.lastIndex + 1; i <= p.maxIndex; i++ {
		if raw, ok := p.tail[i]; ok {
			items = append(items, raw)
		}
	}
	if !validSIWCCompactionTail(items[1:]) {
		return nil, false
	}
	plain, err := json.Marshal(siwcCompactedWindow{siwcWindowOwner: p.owner, Items: items})
	if err != nil {
		return nil, false
	}
	state, err := p.codec.SealCompactionWindow(p.scope, plain)
	if err != nil {
		return nil, false
	}
	public, err := sjson.SetBytes(p.lastItem, "encrypted_content", state)
	if err != nil {
		return nil, false
	}
	history, err := sjson.SetRawBytes(terminal, "response.output", marshalResponseArray(items))
	if err != nil {
		return nil, false
	}
	p.history = history
	p.diagnostic.RetainedTail = len(items) - 1
	return public, true
}

func openSIWCWindow(codec gatewayCompactionCodec, owner, state string) (siwcCompactedWindow, error) {
	var window siwcCompactedWindow
	opener, ok := codec.(siwcWindowCodec)
	if !ok {
		return window, invalidGatewayCompaction()
	}
	raw, err := opener.OpenCompactionWindow(owner, state)
	if err != nil || json.Unmarshal(raw, &window) != nil || window.AccountID <= 0 || window.Credential == "" || len(window.Items) < 2 || !validSIWCCompactionTail(window.Items[1:]) {
		return siwcCompactedWindow{}, invalidGatewayCompaction()
	}
	head := gjson.ParseBytes(window.Items[0])
	token := head.Get("encrypted_content").Str
	if head.Get("type").Str != "compaction" || strings.TrimSpace(token) == "" || database.IsGatewayCompactionState(token) || strings.HasPrefix(token, portableCompactionEnvelopePrefix) {
		return siwcCompactedWindow{}, invalidGatewayCompaction()
	}
	return window, nil
}

func bindSIWCWindow(c *gin.Context, h *Handler, owner siwcWindowOwner) bool {
	a := h.store.FindByID(owner.AccountID)
	id := requestAPIKeyID(c)
	if a == nil || !a.IsSIWC() || a.SessionAccountFailoverReason() != "" || !a.AllowsAPIKey(id) || !h.store.APIKeyAllowsAccount(id, a) {
		return false
	}
	ctx := c.Request.Context()
	if owner.Registration != "" {
		ctx = auth.WithSIWCRegistration(ctx, owner.Registration)
	}
	c.Request = c.Request.WithContext(context.WithValue(ctx, siwcWindowOwnerKey{}, owner))
	return true
}
