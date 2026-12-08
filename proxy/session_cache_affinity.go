package proxy

import (
	"bytes"
	"strings"

	"github.com/tidwall/gjson"
)

// Called only after the existing metadata reader validated the body and proved
// a coherent native root/leaf graph. Codex may use prompt_cache_key in Session-Id
// while keeping the actual root in turn metadata. No other header disagreement
// is excused. Borrow JSON fields and skip opaque payload strings rather than
// decoding/copying input or adding another full JSON validation pass.
func sessionHeaderIsCacheAffinity(header string, body []byte) bool {
	body = bytes.TrimSpace(body)
	if header == "" || len(body) == 0 || body[0] != '{' {
		return false
	}
	root, duplicate := responseObjectView(body)
	if duplicate {
		return false
	}
	key := gjson.ParseBytes(root["prompt_cache_key"])
	if strings.EqualFold(gjson.ParseBytes(root["type"]).String(), "response.create") {
		response := bytes.TrimSpace(root["response"])
		if len(response) > 0 && response[0] == '{' {
			nested, repeated := responseObjectView(response)
			if repeated {
				return false
			}
			if other := gjson.ParseBytes(nested["prompt_cache_key"]); other.Exists() {
				if key.Exists() && (key.Type != gjson.String || other.Type != gjson.String || normalizeSessionGraphValue(key.String()) != normalizeSessionGraphValue(other.String())) {
					return false
				}
				key = other
			}
		}
	}
	return key.Type == gjson.String && normalizeSessionGraphValue(key.String()) == header
}

func sessionGraphConflict(signals codexSessionGraphSignals, reason string) requestRootSessionIdentity {
	return withSessionGraphClassification(requestRootSessionIdentity{
		conflict: true, conflictReason: reason, opaqueWindowOnly: signals.onlyOpaqueWindowHint(),
	}, signals)
}

func (root requestRootSessionIdentity) routingConflictReason() string {
	if root.conflictReason != "" {
		return root.conflictReason
	}
	switch {
	case root.threadSourceConflict:
		return "thread_source_mismatch"
	case root.requestKindConflict:
		return "request_kind_mismatch"
	case root.subagentKindConflict:
		return "subagent_kind_mismatch"
	case root.conflict:
		return "session_identity_conflict"
	default:
		return ""
	}
}
