package proxy

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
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

// Older sever versions issued authenticated checkpoint-and-tail windows.
// Continue to validate them on replay, without creating new mixed windows.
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
