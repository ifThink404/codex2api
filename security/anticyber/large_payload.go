package anticyber

import "strings"

const (
	// maxAntiCyberSegmentBytes bounds a single user text segment inspected by
	// anti-cyber. Larger file pastes / transcripts are skipped per policy.
	maxAntiCyberSegmentBytes = 32 * 1024
	// maxAntiCyberDataURIBase64Bytes is the largest inline data:*;base64, payload
	// retained for anti-cyber inspection.
	maxAntiCyberDataURIBase64Bytes = 2048
	// minAntiCyberBase64RunBytes is the smallest contiguous Base64 character
	// stream treated as an inline binary/file payload.
	minAntiCyberBase64RunBytes = 4096
	// largePayloadProbeBytes bounds the prefix scan used to recognize a giant
	// Base64/data-URI blob with a short co-located question.
	largePayloadProbeBytes = 8 * 1024
)

func isBase64Byte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

func isDataURIHeaderBoundary(c byte) bool {
	return c <= ' ' || c == '"' || c == '\'' || c == '`' || c == '<' || c == '>' || c == '(' || c == ')' || c == '[' || c == ']'
}

func hasBase64DataMarker(s string) bool {
	if len(s) <= maxAntiCyberDataURIBase64Bytes+len(";base64,") {
		return false
	}
	return strings.Contains(s, ";base64,") || strings.Contains(s, ";BASE64,") || strings.Contains(s, ";Base64,")
}

func mayContainLargeInlinePayload(s string) bool {
	if hasBase64DataMarker(s) {
		return true
	}
	if len(s) < minAntiCyberBase64RunBytes {
		return false
	}
	run := 0
	for i := 0; i < len(s); i++ {
		if isBase64Byte(s[i]) {
			run++
			if run >= minAntiCyberBase64RunBytes {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

// filterAntiCyberSegment strips large inline Base64 / data-URI payloads and
// skips single user text segments over 32KiB before any notice stripping,
// normalization, L1 regex or L2 hashing runs.
func filterAntiCyberSegment(text string) (filtered string, strippedBinary bool, skippedOversize bool) {
	if len(text) <= maxAntiCyberDataURIBase64Bytes+len(";base64,") {
		return text, false, false
	}
	if len(text) > maxAntiCyberSegmentBytes {
		probe := text
		if len(probe) > largePayloadProbeBytes {
			probe = text[:largePayloadProbeBytes]
		}
		if !mayContainLargeInlinePayload(probe) {
			return "", false, true
		}
	} else if !mayContainLargeInlinePayload(text) {
		return text, false, false
	}
	cleaned, stripped := stripLargeInlinePayloads(text)
	if !stripped {
		if len(text) > maxAntiCyberSegmentBytes {
			return "", false, true
		}
		return text, false, false
	}
	trimmed := strings.TrimSpace(cleaned)
	if len(trimmed) > maxAntiCyberSegmentBytes {
		return "", true, true
	}
	if trimmed == "" {
		return "", true, false
	}
	return trimmed, true, false
}

func stripLargeInlinePayloads(s string) (string, bool) {
	var b strings.Builder
	last := 0
	hadPayload := false
	flush := func(end int) {
		if !hadPayload {
			hadPayload = true
			if n := min(len(s), maxAntiCyberSegmentBytes+64); n > 0 && end > last {
				b.Grow(n)
			}
		}
		if end > last {
			b.WriteString(s[last:end])
		}
		b.WriteByte('\n')
	}

	runStart := -1
	for i := 0; i < len(s); {
		c := s[i]
		if c == ';' && i+len(";base64,") <= len(s) && strings.EqualFold(s[i:i+len(";base64,")], ";base64,") {
			payloadStart := i + len(";base64,")
			payloadEnd := payloadStart
			for payloadEnd < len(s) && isBase64Byte(s[payloadEnd]) {
				payloadEnd++
			}
			if payloadEnd-payloadStart > maxAntiCyberDataURIBase64Bytes {
				uriStart := i
				lowerBound := max(0, i-512)
				for uriStart > lowerBound && !isDataURIHeaderBoundary(s[uriStart-1]) {
					uriStart--
				}
				header := s[uriStart:i]
				if d := strings.Index(strings.ToLower(header), "data:"); d >= 0 {
					uriStart += d
				}
				if uriStart < last {
					uriStart = last
				}
				flush(uriStart)
				last = payloadEnd
				i = payloadEnd
				runStart = -1
				continue
			}
		}
		if isBase64Byte(c) {
			if runStart < 0 {
				runStart = i
			} else if i-runStart+1 >= minAntiCyberBase64RunBytes {
				if runStart < last {
					runStart = last
				}
				runEnd := i + 1
				for runEnd < len(s) && isBase64Byte(s[runEnd]) {
					runEnd++
				}
				flush(runStart)
				last = runEnd
				i = runEnd
				runStart = -1
				continue
			}
		} else {
			runStart = -1
		}
		i++
	}
	if !hadPayload {
		return s, false
	}
	if last < len(s) {
		b.WriteString(s[last:])
	}
	return b.String(), true
}
