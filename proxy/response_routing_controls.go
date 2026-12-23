package proxy

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// Deployment rollback for the large-envelope and retained-history scan optimizations.
var reuseLargeRequestScans = os.Getenv("CODEX_LARGE_REQUEST_SCAN") != "legacy"

// Unusually wide objects keep the ordinary checked reader. This bounds the
// number of field descriptors held while a request waits for an account.
const maxRetainedResponseFields = 64

// A request-local view for model, tier and continuation decisions. Full-body
// validation, input inspection, policy, and outbound preparation use the source.
type responseRoutingControls struct {
	source         []byte
	scalars        []byte
	fields         map[string]json.RawMessage
	deferredNative bool
	verifiedObject bool
	hasTier        bool
}

func (r *responseRoutingControls) read(c *gin.Context, body []byte) []byte {
	if len(body) < responseProjectionMinBytes {
		return body
	}
	if sameSIWCForwardBuffer(r.source, body) {
		return r.scalars
	}
	if scope := requestEnvelopeScope(c, body); scope != nil {
		if scope.routing.source == nil {
			scope.routing = responseRoutingControls{source: body, scalars: body}
			if scope.fields != nil && !scope.duplicates {
				scope.routing.project(scope.fields)
			}
		}
		*r = scope.routing
		return r.scalars
	}
	*r = responseRoutingControls{source: body, scalars: body}
	if c != nil && c.Request != nil {
		forward, _ := c.Request.Context().Value(siwcForwardKey{}).(*siwcForwardState)
		if forward != nil && forward.fields != nil && sameSIWCForwardBuffer(forward.source, body) {
			r.project(forward.fields)
			return r.scalars
		}
	}
	if !validRequestJSON(body) {
		return body
	}
	raw := bytes.TrimSpace(body)
	if len(raw) == 0 || raw[0] != '{' {
		return body
	}
	fields, duplicates := responseObjectView(raw)
	if !duplicates {
		r.project(fields)
	}
	return r.scalars
}

func (r *responseRoutingControls) project(fields map[string]json.RawMessage) {
	r.verifiedObject = reuseLargeRequestScans
	if r.verifiedObject && len(fields) <= maxRetainedResponseFields {
		r.fields = fields
	}
	r.hasTier = fields["service_tier"] != nil || fields["serviceTier"] != nil
	projected := make(map[string]json.RawMessage, 8)
	size := 0
	for _, key := range [...]string{"model", "stream", "previous_response_id", "reasoning", "reasoning_effort", "service_tier", "serviceTier", "client_metadata"} {
		if value := fields[key]; value != nil {
			size += len(value)
			if size > 32<<10 {
				return
			}
			projected[key] = value
		}
	}
	r.scalars = marshalResponseObject(projected)
	// Only image-only model aliases change the native routing model. Without
	// an explicitly sized image tool or option, the adapter can only inject
	// its standard valid default size. Keep ambiguous/image/ID requests eager.
	model := gjson.ParseBytes(fields["model"])
	if model.Type != gjson.String || isImageOnlyModel(strings.TrimSpace(model.Str)) || fields["previous_response_id"] != nil || fields["size"] != nil {
		return
	}
	if tools := fields["tools"]; len(tools) > 0 {
		if tools[0] != '[' {
			return
		}
		for _, tool := range responseArrayView(tools) {
			if len(tool) == 0 || tool[0] != '{' {
				return
			}
			obj, dup := responseObjectView(tool)
			if dup || strings.TrimSpace(gjson.ParseBytes(obj["type"]).String()) != "function" {
				return
			}
		}
	}
	r.deferredNative = true
}

// Only syntax travels with this exact buffer. Readers that need to edit the
// field map must take their own copy; rules and ownership are attempt-specific.
func (r *responseRoutingControls) verifiedFields(body []byte) map[string]json.RawMessage {
	if r != nil && sameSIWCForwardBuffer(r.source, body) {
		return r.fields
	}
	return nil
}

func (r *responseRoutingControls) decoded(body []byte) (map[string]any, bool) {
	if r != nil && r.verifiedObject && sameSIWCForwardBuffer(r.source, body) {
		return decodeValidatedResponsesObject(body)
	}
	return decodeSingleResponsesObject(body)
}

// Keep both checks on the original validated object only while the
// buffer matches. A rewritten alias must pass through the normal reader.
func (r *responseRoutingControls) normalizeResponsesControls(body []byte) ([]byte, error) {
	if !r.verifiedObject || r.hasTier || !sameSIWCForwardBuffer(r.source, body) {
		body = normalizeServiceTierField(body)
	}
	return normalizeResponsesFunctionNamesFromFields(body, r.verifiedFields(body))
}
