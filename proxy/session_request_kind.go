package proxy

// Compatibility headers can describe the WS handshake/prewarm while the body
// describes the current turn. Keep each carrier's internal conflicts, then
// offer a body-stage override for the native-root resolver to validate.
// This only consumes evidence collected by the existing metadata walk.
func mergeRequestKindEvidence(header, body sessionGraphLabelEvidence, bodyValidated bool) (sessionGraphLabelEvidence, string) {
	merged := header
	if body.value != "" {
		merged.add(body.value, 128)
	}
	merged.conflict = merged.conflict || body.conflict
	if bodyValidated && !header.conflict && !body.conflict && header.value != body.value &&
		conversationRequestKind(header.value) && conversationRequestKind(body.value) {
		return merged, body.value
	}
	return merged, ""
}

func conversationRequestKind(kind string) bool {
	switch kind {
	case "prewarm", "turn", "compaction":
		return true
	default:
		return false
	}
}
