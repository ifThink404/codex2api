package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"

	"github.com/codex2api/internal/jsonview"
	"github.com/codex2api/internal/requestprep"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// Context-free projections stay on the existing reader. A new request can use
// the optimized scanner without changing another session in the same scheduler.
type responseJSONParser bool

// Share a field index at 4 KiB and above. Small requests keep direct readers.
const responseProjectionMinBytes = 4 << 10

const standardResponseParser responseJSONParser = false
const preparedResponseParser responseJSONParser = true

func responseParserFor(ctx context.Context) responseJSONParser {
	return responseJSONParser(requestprep.Optimized(ctx))
}

func ginResponseParser(c *gin.Context) responseJSONParser {
	if c == nil || c.Request == nil {
		return responseParserFor(nil)
	}
	return responseParserFor(c.Request.Context())
}
func (p responseJSONParser) request(raw []byte) bool  { return p.validate(raw, json.Valid) }
func (p responseJSONParser) envelope(raw []byte) bool { return p.validate(raw, gjson.ValidBytes) }

func preparationMetadataHeaders(c *gin.Context, headers http.Header, body []byte) http.Header {
	if !ginResponseParser(c) {
		return CodexRequestMetadataHeaders(headers, body)
	}
	return codexRequestMetadataHeaders(headers, body, requestEnvelopeField(c, body, "client_metadata"))
}
func preparationField(c *gin.Context, body []byte, key string) gjson.Result {
	if !ginResponseParser(c) {
		return gjson.GetBytes(body, key)
	}
	return requestEnvelopeField(c, body, key)
}

func preparationCompacted(c *gin.Context, body []byte) bool {
	if !ginResponseParser(c) {
		return requestBodyCompactionMeta(body).ProtocolTriggered
	}
	return requestCompactionMetaForBody(c, body).ProtocolTriggered
}

func (a siwcRequestAdaptation) sentItemCount(ctx context.Context, body []byte) int {
	if responseParserFor(ctx) {
		return a.sentItems
	}
	return int(gjson.GetBytes(body, "input.#").Int())
}

// Project a fixed set of direct keys from an immutable, otherwise unindexed
// envelope. Duplicate requested keys or malformed JSON use the original
// reader. Ignore unbounded extension fields rather than keying a map on them.
// Values borrow body and must be consumed synchronously.
func scanLargeRequestControls(body []byte, include func(string) bool) map[string]json.RawMessage {
	raw := bytes.TrimSpace(body)
	if len(raw) == 0 || raw[0] != '{' || !preparedResponseParser.request(body) {
		return nil
	}
	fields := make(map[string]json.RawMessage, 8)
	if !jsonview.Visit(borrowedJSONString(raw), func(key, value string, start int) bool {
		if !include(key) {
			return true
		}
		if _, exists := fields[key]; exists {
			fields = nil
			return false
		}
		fields[key] = raw[start : start+len(value) : start+len(value)]
		return true
	}) {
		return nil
	}
	return fields
}
