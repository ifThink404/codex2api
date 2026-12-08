package proxy

import (
	"encoding/json"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

type gatewayCompactionCodec interface {
	SealGatewayCompactionSummary(scope, summary string) (string, error)
	OpenGatewayCompactionSummary(scope, state string) (string, error)
}

type gatewayCompactionContextKey struct{}
type gatewayCompactionContext struct {
	codec gatewayCompactionCodec
	owner string
}

func invalidGatewayCompaction() *api.APIError {
	return api.NewAPIError(api.ErrorCode("invalid_compaction_state"), "压缩状态无效或不属于当前调用方，请使用原调用凭据，或携带完整历史重试。", api.ErrorTypeInvalidRequest)
}

// Only direct protocol items are restored. Nested tool results and user text
// remain byte-exact; RawMessage also preserves large integer arguments.
func restoreGatewayCompactionItems(codec gatewayCompactionCodec, owner string, items []json.RawMessage) ([]json.RawMessage, bool, error) {
	out, changed, _, err := restoreGatewayCompactionItemsWithRecovery(codec, owner, items, false)
	return out, changed, err
}

type gatewayCompactionRecoveryDiagnostic struct {
	Mode     string `json:"mode"`
	Result   string `json:"result"`
	Restored int    `json:"restored"`
	Dropped  int    `json:"dropped"`
	Reason   string `json:"reason,omitempty"`
}

const missingGatewayCompactionNotice = "An earlier conversation summary is unavailable. Continue using the readable context in this request. Do not invent missing history; ask for the current task if it is not provided."

// Authentication is never relaxed: a checkpoint either opens for this caller
// or its entire protocol item is omitted. No alternate owner/key is tried.
func restoreGatewayCompactionItemsWithRecovery(codec gatewayCompactionCodec, owner string, items []json.RawMessage, relaxed bool) ([]json.RawMessage, bool, *gatewayCompactionRecoveryDiagnostic, error) {
	var out []json.RawMessage
	var diagnostic *gatewayCompactionRecoveryDiagnostic
	for i, item := range items {
		if !isResponsesCompactionItemType(gjson.GetBytes(item, "type").String()) {
			if out != nil {
				out = append(out, item)
			}
			continue
		}
		state := gjson.GetBytes(item, "encrypted_content").String()
		if !database.IsGatewayCompactionState(state) {
			if out != nil {
				out = append(out, item)
			}
			continue
		}
		if diagnostic == nil {
			diagnostic = &gatewayCompactionRecoveryDiagnostic{Mode: "strict", Result: "restored"}
			if relaxed {
				diagnostic.Mode = "relaxed"
			}
		}
		var summary string
		var err error
		if codec == nil {
			err = invalidGatewayCompaction()
		} else {
			summary, err = codec.OpenGatewayCompactionSummary(owner, state)
		}
		if err != nil {
			diagnostic.Reason = "unverifiable_checkpoint"
			if !relaxed {
				diagnostic.Result = "rejected"
				return nil, false, diagnostic, invalidGatewayCompaction()
			}
			diagnostic.Result = "restarted"
			diagnostic.Dropped++
		}
		if out == nil {
			out = make([]json.RawMessage, 0, len(items))
			out = append(out, items[:i]...)
		}
		if err == nil {
			restored, _ := json.Marshal(responsesCompactionDeveloperMessage(summary))
			out = append(out, restored)
			diagnostic.Restored++
		}
	}
	if out == nil {
		return items, false, diagnostic, nil
	}
	return out, true, diagnostic, nil
}

func (h *Handler) restoreGatewayCompaction(c *gin.Context, body []byte) ([]byte, *api.APIError) {
	// Reuse metadata already captured at ingress. Ordinary turns incur no
	// additional body scan, allocation, database query or model request.
	meta, ok := cachedRequestCompactionMeta(c)
	if !ok || !meta.HasHistory {
		return body, nil
	}
	// Sealing occurs after verified transport identity is bound by routing.
	// Restore must use that same identity, before affinity or dispatch runs.
	h.primeNewAPIPolicyContext(c, ingressRequestBody(c, body))
	status, policy := h.cachedNewAPIPolicyAuditState(c)
	bindTransportOwner(c, policy, (status == "verified" || status == "signed_response") && policy.MetaVerified)
	root, valid := siwcObjectView(body)
	if !valid {
		return body, nil
	} // Ordinary request validation owns malformed JSON.
	raw := root["input"]
	items := responseArrayView(raw)
	single := len(raw) > 0 && raw[0] == '{'
	if single {
		items = []json.RawMessage{raw}
	}
	items, changed, diagnostic, err := restoreGatewayCompactionItemsWithRecovery(h.db, responseCacheOwnerForRequest(c, requestAPIKeyID(c)), items, currentRuntimeSettings().CodexForkAccountFallbackEnabled)
	if diagnostic != nil {
		usageRequestDiagnosticState(c).CompactionRecovery = diagnostic
	}
	if err != nil {
		return nil, invalidGatewayCompaction()
	}
	if !changed {
		return body, nil
	}
	// A verified checkpoint explicitly replaces the preceding context. Keep
	// the supplied replay (including every item after it), rather than prepend
	// an older response chain or require its cache/socket to still exist. This
	// also prevents an expired one-hop account hint from pinning a portable
	// checkpoint to its former upstream. Native/foreign states never enter here.
	delete(root, "previous_response_id")
	if diagnostic.Dropped > 0 {
		// The old checkpoint cannot justify any continuation handle. Keep all
		// supplied readable items and use a neutral notice even if none remain.
		delete(root, "conversation")
		delete(root, "conversation_id")
		notice, _ := json.Marshal(map[string]string{"type": "message", "role": "user", "content": missingGatewayCompactionNotice})
		items = append([]json.RawMessage{notice}, items...)
		single = false
	}
	if single {
		root["input"] = items[0]
	} else {
		root["input"], _ = json.Marshal(items)
	}
	out := marshalResponseObject(root)
	if diagnostic.Dropped > 0 {
		// Drop only protocol Turn-State carriers, never fields in tool JSON/text.
		out, c.Request.Header = rewriteRequestTurnState(out, c.Request.Header, func(string, string) string { return "" })
		// Later preserve-input preparation must not resurrect the rejected item.
		c.Set(preservedInputSnapshotKey, out)
	}
	return out, nil
}
