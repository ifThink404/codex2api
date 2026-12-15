package proxy

import "github.com/codex2api/internal/jsonview"

func validRequestJSON(raw []byte) bool {
	return responseJSONParser(reuseLargeRequestScans).request(raw)
}

func validGJSONEnvelope(raw []byte) bool {
	return responseJSONParser(reuseLargeRequestScans).envelope(raw)
}

func (parser responseJSONParser) validate(raw []byte, valid func([]byte) bool) bool {
	if !parser {
		return jsonview.ValidateLegacy(raw, valid)
	}
	return jsonview.Validate(raw, valid)
}
