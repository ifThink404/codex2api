package proxy

import (
	"encoding/json"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
)

// Use views only for the original immutable input. Keep duplicate, remapped,
// legacy and small requests on their usual validation and decoding path.
func chatIngressRules(c *gin.Context, body []byte) map[string][]api.ValidationRule {
	rules := api.ChatCompletionValidationRules()
	if s := requestEnvelopeScope(c, body); s != nil && s.valid && !s.duplicates && reuseLargeRequestScans && ginResponseParser(c) == preparedResponseParser && len(s.fields["messages"]) >= responseProjectionMinBytes {
		rules["messages"] = api.IndexedChatMessageRules()
	}
	return rules
}

func chatIngressRequest(c *gin.Context, body []byte) openAIRequest {
	if reuseLargeRequestScans && ginResponseParser(c) == preparedResponseParser {
		if s := requestEnvelopeScope(c, body); s != nil && s.valid && !s.duplicates && s.fields != nil {
			if req, ok := decodeLargeChatRequest(body, s.fields); ok {
				return req
			}
		}
	}
	return cachedOrParse(body)
}

// encoding/json uses case-insensitive field matching. Allow only simple,
// unambiguous key spellings in this fast path. Never pass the resulting
// borrowed message slices into the global decoded request cache.
func simpleChatKeys(fields map[string]json.RawMessage, root bool) bool {
	if len(fields) > maxRetainedResponseFields {
		return false
	}
	for k := range fields {
		if root && k == "serviceTier" {
			continue
		}
		for i := 0; i < len(k); i++ {
			if k[i] >= 128 || 'A' <= k[i] && k[i] <= 'Z' {
				return false
			}
		}
	}
	return true
}

// Decode small controls with the original structs, omitting only the validated
// array/message content being borrowed. Use a cumulative control budget so a
// long list of small objects cannot become an expensive re-encoding loop.
func decodeLargeChatRequest(body []byte, fields map[string]json.RawMessage) (openAIRequest, bool) {
	var req openAIRequest
	messages := fields["messages"]
	if len(messages) < responseProjectionMinBytes || messages[0] != '[' || len(body)-len(messages) > 128<<10 || !simpleChatKeys(fields, true) {
		return req, false
	}
	rows := responseArrayView(messages)
	if len(rows) == 0 || len(rows) > 128 {
		return req, false
	}
	controls := make(map[string]json.RawMessage, len(fields))
	for k, v := range fields {
		if k != "messages" {
			controls[k] = v
		}
	}
	if json.Unmarshal(marshalResponseObject(controls), &req) != nil {
		return openAIRequest{}, false
	}
	req.Messages = make([]openAIMessage, len(rows))
	budget := 128 << 10
	for i, row := range rows {
		if len(row) == 0 || row[0] != '{' {
			return openAIRequest{}, false
		}
		item, dup := responseObjectView(row)
		if dup || !simpleChatKeys(item, false) {
			return openAIRequest{}, false
		}
		content := item["content"]
		budget -= len(row) - len(content)
		if budget < 0 {
			return openAIRequest{}, false
		}
		delete(item, "content")
		if json.Unmarshal(marshalResponseObject(item), &req.Messages[i]) != nil {
			return openAIRequest{}, false
		}
		req.Messages[i].Content = content[:len(content):len(content)]
	}
	return req, true
}

// The ingress index has already validated controls and outer array structure.
// Use an independent immutable view for later dispatch reads.
func chatControlBody(c *gin.Context, body []byte) []byte {
	if !reuseLargeRequestScans || ginResponseParser(c) != preparedResponseParser {
		return body
	}
	if s := requestEnvelopeScope(c, body); s != nil && s.valid && !s.duplicates && s.fields != nil {
		var controls responseRoutingControls
		return controls.read(c, body)
	}
	return body
}
