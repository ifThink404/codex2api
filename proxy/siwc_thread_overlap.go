package proxy

import (
	"context"
	"encoding/json"
	"strings"
	"unsafe"

	"github.com/tidwall/gjson"
)

type siwcThreadBranchKey struct{}
type siwcThreadBranchDecisionKey struct{}
type siwcAdmissionBodyKey struct{}
type siwcAdmissionBody struct{ body []byte }

// Run only on contention. A complete Responses input can execute on another
// socket of the same agent; an explicit reference or an orphan tool result
// cannot. This is a dependency check, not an upstream item-schema allowlist.
// Unknown inline items are forwarded unchanged for upstream validation.
func siwcIndependentThreadInput(body []byte) bool {
	reason, _ := siwcThreadInputIssue(body)
	return reason == ""
}

func siwcThreadInputIssue(body []byte) (string, *int) {
	// Borrow immutable ingress bytes only during this call. No Result or
	// substring escapes; avoid copying a multi-MiB history for a queue decision.
	view := unsafe.String(unsafe.SliceData(body), len(body))
	var input gjson.Result
	var previous, conversation bool
	gjson.Parse(view).ForEach(func(key, value gjson.Result) bool {
		switch key.String() {
		case "previous_response_id":
			previous = value.String() != ""
		case "conversation":
			conversation = value.Exists()
		case "input":
			input = value
		}
		return true
	})
	if previous {
		return "previous_response_dependency", nil
	}
	if conversation {
		return "conversation_dependency", nil
	}
	if input.Type == gjson.String {
		if input.String() != "" {
			return "", nil
		}
		return "empty_input", nil
	}
	if !input.IsArray() {
		return "invalid_input", nil
	}
	var calls siwcInputCallHistory
	count := 0
	var reason string
	input.ForEach(func(_, item gjson.Result) bool {
		reason = calls.dependency(item, false)
		if reason != "" {
			return false
		}
		count++
		return true
	})
	if reason != "" {
		return reason, &count
	}
	if count == 0 {
		return "empty_input", nil
	}
	return "", nil
}

// Search transport selection supplies the already expanded, account-scoped
// input. A result can only move to HTTP with the call that produced it.
func siwcSearchInputIndependent(input []json.RawMessage) bool {
	var calls siwcInputCallHistory
	for _, raw := range input {
		if calls.dependency(gjson.Parse(borrowedJSONString(raw)), true) != "" {
			return false
		}
	}
	return len(input) != 0
}

type siwcInputCallHistory map[string]string

func (calls *siwcInputCallHistory) remember(id, kind string) {
	if id == "" {
		return
	}
	if *calls == nil {
		*calls = make(siwcInputCallHistory)
	}
	(*calls)[id] = kind
}

func (calls *siwcInputCallHistory) dependency(item gjson.Result, allowChatPairs bool) string {
	if !item.IsObject() {
		return "invalid_input_item"
	}
	var kind, role, callID, chatCallID string
	var assistantCalls gjson.Result
	item.ForEach(func(key, value gjson.Result) bool {
		switch key.String() {
		case "type":
			kind = value.String()
		case "role":
			role = value.String()
		case "call_id":
			callID = value.String()
		case "tool_call_id":
			chatCallID = value.String()
		case "tool_calls":
			assistantCalls = value
		}
		return true
	})
	chatMessage := allowChatPairs && (kind == "" || kind == "message")
	if role == "tool" {
		if chatMessage && (*calls)[chatCallID] == "function_call" {
			return ""
		}
		return "tool_role_dependency"
	}
	if chatMessage && role == "assistant" && assistantCalls.IsArray() {
		assistantCalls.ForEach(func(_, call gjson.Result) bool {
			if call.Get("type").String() == "function" {
				calls.remember(call.Get("id").String(), "function_call")
			}
			return true
		})
	}
	switch kind {
	case "item_reference":
		return "item_reference"
	case "function_call", "custom_tool_call":
		calls.remember(callID, kind)
	case "function_call_output", "custom_tool_call_output":
		want := "function_call"
		if kind == "custom_tool_call_output" {
			want = "custom_tool_call"
		}
		if (*calls)[callID] != want {
			return "orphan_tool_output"
		}
	case "":
		if role == "" {
			return "invalid_message_role"
		}
	default:
		if strings.EqualFold(strings.TrimSpace(kind), "compaction_trigger") {
			return "explicit_compaction"
		}
	}
	// A hosted call record or another inline item does not establish a
	// connection dependency. Leave the item intact for upstream validation.
	return ""
}

type siwcThreadBranchDiagnostic struct {
	Allowed         bool   `json:"allowed"`
	Reason          string `json:"reason"`
	BodyComparison  string `json:"body_comparison,omitempty"`
	RequestFullHash string `json:"request_full_hash,omitempty"`
	HolderFullHash  string `json:"holder_full_hash,omitempty"`
	InputIndex      *int   `json:"input_index,omitempty"`
}

func siwcAdmissionInputBody(ctx context.Context, body []byte) []byte {
	if original, ok := ctx.Value(siwcAdmissionBodyKey{}).(*siwcAdmissionBody); ok && original.body != nil {
		return original.body
	}
	return body
}

func siwcThreadBranchDecision(ctx context.Context, body []byte, initial *siwcLeaseHolderDiagnostic, fingerprint *siwcBodyFingerprint) *siwcThreadBranchDiagnostic {
	d := &siwcThreadBranchDiagnostic{Reason: "missing_binding"}
	b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if b == nil {
		return d
	}
	d.Reason = "native_thread_unavailable"
	if !b.nativeThread {
		return d
	}
	d.Reason = "scope_not_thread"
	if b.transportScopeKind != "thread" {
		return d
	}
	d.Reason = "holder_not_ready"
	if initial == nil || initial.Request == nil {
		return d
	}
	body = siwcAdmissionInputBody(ctx, body)
	d.Reason = "previous_response_dependency"
	if gjson.GetBytes(body, "previous_response_id").String() != "" {
		return d
	}
	d.Reason = "same_idempotency_key"
	if key := b.queueIdentity.IdempotencyHash; key != "" && key == initial.Request.IdempotencyHash {
		return d
	}
	d.Reason = "body_comparison_unavailable"
	current, held := b.queueIdentity.BodyEdgeHash, initial.Request.BodyEdgeHash
	if current == "" || held == "" {
		return d
	}
	d.BodyComparison = "different_edges"
	if current == held {
		d.BodyComparison = "equal_edges_full_unavailable"
		d.HolderFullHash = fingerprint.digest(initial.RequestID)
		if d.HolderFullHash == "" {
			return d
		}
		d.RequestFullHash = siwcFullBodyHash(body)
		if d.RequestFullHash == d.HolderFullHash {
			d.BodyComparison, d.Reason = "equal_full_body", "identical_request_body"
			return d
		}
		d.BodyComparison = "different_full_body"
	}
	d.Reason, d.InputIndex = siwcThreadInputIssue(body)
	if d.Reason != "" {
		return d
	}
	d.Allowed, d.Reason = true, "different_complete_input"
	return d
}
