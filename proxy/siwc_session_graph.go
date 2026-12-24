package proxy

import (
	"encoding/json"
	"strings"

	"github.com/codex2api/internal/jsonview"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// Use the original ingress controls. A later adapter can drop session aliases
// that were supplied explicitly, including a deliberate empty/reset value.
func siwcHeaderlessPrevious(c *gin.Context, body []byte) bool {
	var fields map[string]json.RawMessage
	if s := requestEnvelopeScope(c, body); s != nil {
		if !s.valid || s.duplicates || s.fields == nil {
			return false
		}
		fields = s.fields
	} else if f := responseFrameFactsFor(c, body); f != nil {
		fields = f.fields
	}
	var previous string
	if fields != nil {
		if fields["session_id"] != nil || fields["thread_id"] != nil || fields["conversation"] != nil ||
			fields["conversation_id"] != nil || fields["prompt_cache_key"] != nil {
			return false
		}
		previous = borrowedJSONString(fields["previous_response_id"])
	} else {
		// Never walk a large attachment to discover an optional cache hint.
		if len(body) > 64<<10 {
			return false
		}
		blocked := false
		if !jsonview.Visit(borrowedJSONString(body), func(key, raw string, _ int) bool {
			switch key {
			case "session_id", "thread_id", "conversation", "conversation_id", "prompt_cache_key":
				blocked = true
			case "previous_response_id":
				blocked = previous != ""
				previous = raw
			}
			return !blocked
		}) || blocked {
			return false
		}
	}
	return len(previous) > 2 && len(previous) <= 1024 && previous[0] == '"' && strings.TrimSpace(gjson.Parse(previous).Str) != ""
}

type siwcSessionGraphViews struct {
	root, transport, client codexSessionGraphSignals
}

// Both socket partitioning and outbound headers consume the same immutable
// input. Read its metadata once, synchronously; never cache body-backed JSON
// across rewrites, requests or WS frames. Preserve their distinct frame rules.
func readSIWCSessionGraphViews(c *gin.Context, body []byte) (views siwcSessionGraphViews) {
	if c == nil || c.Request == nil {
		return views
	}
	metadata := readRequestSessionGraphBodyMetadata(c, body)
	views.root = collectCodexSessionGraphMetadata(c.Request.Header, metadata)
	views.transport, views.client = views.root, views.root
	if isResponsesWebSocketUpgradeRequest(c.Request) && metadata.frame {
		frame := collectCodexSessionGraphMetadata(nil, metadata)
		if len(frame.threads)+len(frame.windows)+len(frame.metadataRoots) > 0 {
			views.transport = frame
		}
		if len(frame.threads)+len(frame.metadataRoots) > 0 {
			views.client = frame
		}
	}
	return views
}
