package proxy

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const requestEnvelopeScopeKey = "request_envelope_read_scope"

type requestEnvelopeReadScope struct {
	body             []byte
	valid            bool
	metadata         sessionGraphBodyMetadata
	fields           map[string]json.RawMessage
	duplicates       bool
	installationRead bool
	installation     string
	compactionRead   bool
	compaction       requestCompactionMeta
	routing          responseRoutingControls
}

// Bind one immutable body during synchronous ingress. Readers of a rewritten
// buffer miss the scope. Release it before dispatch, retries or another WS frame.
func beginRequestEnvelopeRead(c *gin.Context, body []byte) func() {
	return bindRequestEnvelopeRead(c, body, false)
}

// Earlier stages use different duplicate-key and malformed JSON semantics.
// Only share a single, unambiguous object between those stages.
func beginResponsesIngressRead(c *gin.Context, body []byte) func() {
	return bindRequestEnvelopeRead(c, body, true)
}

func bindRequestEnvelopeRead(c *gin.Context, body []byte, requireUniqueObject bool) func() {
	if c == nil || len(body) < 32<<10 {
		return func() {}
	}
	previous, hadPrevious := c.Get(requestEnvelopeScopeKey)
	if current, _ := previous.(*requestEnvelopeReadScope); current != nil && sameSIWCForwardBuffer(current.body, body) {
		return func() {}
	}
	parser := ginResponseParser(c)
	scope := &requestEnvelopeReadScope{body: body, valid: parser.request(body)}
	if scope.valid {
		raw := bytes.TrimSpace(body)
		if raw[0] == '{' {
			scope.fields, scope.duplicates = parser.object(raw)
		}
	}
	if requireUniqueObject && (scope.fields == nil || scope.duplicates) {
		return func() {}
	}
	if scope.valid {
		if scope.duplicates {
			scope.metadata = readValidatedSessionGraphBodyMetadata(body)
		} else {
			scope.metadata = sessionGraphBodyMetadata{validated: true, client: gjson.ParseBytes(scope.fields["client_metadata"])}
			scope.metadata.frame = strings.EqualFold(strings.TrimSpace(gjson.ParseBytes(scope.fields["type"]).String()), "response.create")
			if scope.metadata.frame {
				scope.metadata.nested = gjson.GetBytes(scope.fields["response"], "client_metadata")
			}
		}
	}
	c.Set(requestEnvelopeScopeKey, scope)
	active := true
	return func() {
		if active {
			active = false
			if hadPrevious {
				c.Set(requestEnvelopeScopeKey, previous)
			} else {
				c.Delete(requestEnvelopeScopeKey)
			}
		}
	}
}

// GetBytes returns an owned result. Keep that property for identity and
// diagnostic values that may outlive this scope.
func requestEnvelopeField(c *gin.Context, body []byte, key string) gjson.Result {
	if s := requestEnvelopeScope(c, body); s != nil && s.fields != nil && !s.duplicates {
		return gjson.ParseBytes(s.fields[key])
	}
	return gjson.GetBytes(body, key)
}

func validateResponsesIngressFields(c *gin.Context, v *api.Validator, rules map[string][]api.ValidationRule) *api.ValidationResult {
	if s := requestEnvelopeScope(c, v.Body); s != nil && s.fields != nil && !s.duplicates {
		return v.ValidateFields(rules, func(key string) gjson.Result { return sessionContextValue(s.fields[key]) })
	}
	return v.ValidateRequest(rules)
}

func validateIngressMetadataDuplicates(c *gin.Context, body []byte) error {
	if s := requestEnvelopeScope(c, body); s != nil && s.fields != nil && !s.duplicates {
		var container json.RawMessage
		for key, value := range s.fields {
			if isCodexMetadataContainer(outboundMetadataField(key)) {
				if container != nil {
					// Multiple containers may fail differently. Preserve wire-order errors.
					return validateCodexMetadataDuplicates(body, false, 0)
				}
				container = value
			}
		}
		if container == nil {
			return nil
		}
		return validateCodexMetadataDuplicates(container, true, 1)
	}
	return validateCodexMetadataDuplicates(body, false, 0)
}

func (s *requestEnvelopeReadScope) compactionMeta() requestCompactionMeta {
	if !s.compactionRead {
		if s.valid && !s.duplicates {
			s.compaction = requestCompactionMetaFromFields(s.fields)
		} else {
			s.compaction = requestBodyCompactionMeta(s.body)
		}
		s.compactionRead = true
	}
	return s.compaction
}

func inferredSessionCompactionForContext(c *gin.Context, body []byte) bool {
	if s := requestEnvelopeScope(c, body); s != nil && s.valid && !s.duplicates {
		meta := s.compactionMeta()
		// gjson.Array also wraps a direct object as one item. Preserve that
		// legacy inference behavior in addition to ordinary history arrays.
		return meta.ProtocolTriggered || meta.HasHistory
	}
	return requestBodyHasCompactionTrigger(body) || inferredSessionHasCompaction(body)
}

func requestEnvelopeScope(c *gin.Context, body []byte) *requestEnvelopeReadScope {
	if c == nil || len(body) < 32<<10 {
		return nil
	}
	value, _ := c.Get(requestEnvelopeScopeKey)
	scope, _ := value.(*requestEnvelopeReadScope)
	if scope != nil && sameSIWCForwardBuffer(scope.body, body) {
		return scope
	}
	return nil
}

func readRequestSessionGraphBodyMetadata(c *gin.Context, body []byte) sessionGraphBodyMetadata {
	if scope := requestEnvelopeScope(c, body); scope != nil {
		return scope.metadata
	}
	return readSessionGraphBodyMetadata(body)
}
