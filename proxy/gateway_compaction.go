package proxy

import (
	"encoding/json"
	"strings"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

type gatewayCompactionCodec interface {
	OpenGatewayCompactionSummary(scope, state string) (string, error)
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
	window     *siwcWindowOwner
	Mode       string `json:"mode"`
	Result     string `json:"result"`
	Restored   int    `json:"restored"`
	Dropped    int    `json:"dropped"`
	Reason     string `json:"reason,omitempty"`
	Validation string `json:"validation,omitempty"`
}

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
		if strings.HasPrefix(state, database.GatewayCompactionWindowPrefix) {
			window, openErr := openSIWCWindow(codec, owner, state)
			if openErr != nil || (diagnostic.window != nil && *diagnostic.window != window.siwcWindowOwner) {
				diagnostic.Result, diagnostic.Reason = "rejected", "unverifiable_window"
				return nil, false, diagnostic, invalidGatewayCompaction()
			}
			if out == nil {
				out = append(make([]json.RawMessage, 0, len(items)+len(window.Items)), items[:i]...)
			}
			out = append(out, window.Items...)
			ownerCopy := window.siwcWindowOwner
			diagnostic.window = &ownerCopy
			diagnostic.Restored++
			continue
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
			if diagnostic.Validation == "" {
				diagnostic.Validation = database.CompactionStateFailureReason(err)
			}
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
	items, changed, diagnostic, err := restoreGatewayCompactionItemsWithRecovery(h.db, responseCacheOwnerForRequest(c, requestAPIKeyID(c)), items, currentRuntimeSettings().CodexForkAccountFallbackEnabled && !preserveEncryptedItems(c.Request.Context()))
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
	if diagnostic.window != nil {
		if !bindSIWCWindow(c, h, *diagnostic.window) {
			return nil, invalidGatewayCompaction()
		}
		single = false
	}
	if diagnostic.Dropped > 0 {
		// The old checkpoint cannot justify any continuation handle. Keep all
		// supplied input; an empty recovery cannot start a new model turn.
		delete(root, "conversation")
		delete(root, "conversation_id")
		if hasInput, _ := inspectKeptRestartInput(items); !hasInput {
			return nil, invalidGatewayCompaction()
		}
		single = false
	}
	if single {
		root["input"] = items[0]
	} else {
		root["input"], _ = json.Marshal(items)
	}
	out := marshalResponseObject(root)
	if diagnostic.window != nil {
		c.Request = c.Request.WithContext(withExpandedEncryptedHistory(c.Request.Context(), out))
	}
	if preserveEncryptedItems(c.Request.Context()) {
		c.Set(preservedInputSnapshotKey, out)
	}
	if diagnostic.Dropped > 0 {
		// Drop only protocol Turn-State carriers, never fields in tool JSON/text.
		out, c.Request.Header = rewriteRequestTurnState(out, c.Request.Header, func(string, string) string { return "" })
		// Later preserve-input preparation must not resurrect the rejected item.
		c.Set(preservedInputSnapshotKey, out)
	}
	return out, nil
}
