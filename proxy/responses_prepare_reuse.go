package proxy

// The two route adapters mutate containers, but decoded strings/numbers are
// immutable. Copy the small container graph rather than decoding megabytes of
// text a second time. This is request-local and never a response/history cache.
func cloneResponsesPreparationValue(value any) any {
	switch value := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(value))
		for key, child := range value {
			out[key] = cloneResponsesPreparationValue(child)
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, child := range value {
			out[i] = cloneResponsesPreparationValue(child)
		}
		return out
	default:
		return value
	}
}

type responsesPreparationSource struct {
	body   []byte
	object map[string]any
}

func (routing *responseRoutingControls) prepareWithSharedSource(raw []byte, owner string, preserve ...bool) (responsesBodyPreparation, responsesPreparationSource) {
	if len(raw) < responseProjectionMinBytes {
		return prepareResponsesBodyForOwnerDecoded(raw, owner, nil, true, preserve...), responsesPreparationSource{}
	}
	object, valid := routing.decoded(raw)
	if !valid {
		return prepareResponsesBodyForOwnerDecoded(raw, owner, nil, true, preserve...), responsesPreparationSource{}
	}
	copy := cloneResponsesPreparationValue(object).(map[string]any)
	prepared := prepareResponsesBodyForOwnerDecoded(raw, owner, copy, true, preserve...)
	return prepared, responsesPreparationSource{body: raw, object: object}
}

// Consume the untouched tree once. A rewritten request (including encrypted
// recovery) must decode its own body, never reuse the first attempt's input.
func (s *responsesPreparationSource) openAI(raw []byte, routing *responseRoutingControls, opts openAIResponseOptions) []byte {
	object := s.object
	match := object != nil && sameSIWCForwardBuffer(s.body, raw)
	*s = responsesPreparationSource{}
	if match {
		return prepareOpenAIResponsesObject(raw, object, opts)
	}
	return prepareOpenAIResponsesBody(raw, routing.verifiedFields(raw), opts)
}
