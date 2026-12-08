package cache

import (
	"bytes"
	"unicode/utf8"
)

// MatchesNormalizedResponseContextItem compares a previously seen wire form
// with an immutable, validated normalized item without allocating another copy.
// It is only a cache reuse check, never a replacement for validating new input.
// Unsupported escapes fall back to the normalizer. Comparing the complete
// result, rather than trusting its lookup digest, also protects hash collisions.
func MatchesNormalizedResponseContextItem(item, normalized []byte) bool {
	// The normalizer deliberately leaves slash-only escapes alone. Keep its
	// eligibility gate even for a digest collision or a differently encoded item.
	if !responseContextItemNeedsStringNormalization(item) {
		return bytes.Equal(item, normalized)
	}
	// The checked normalizer replaces invalid UTF-8 when string normalization
	// is needed. The byte-only escape path cannot reproduce that fallback.
	if !utf8.Valid(item) {
		return false
	}
	position, last := 0, 0
	match := func(part []byte) bool {
		if len(part) > len(normalized)-position || !bytes.Equal(part, normalized[position:position+len(part)]) {
			return false
		}
		position += len(part)
		return true
	}
	for i := 0; i < len(item); {
		next := bytes.IndexByte(item[i:], '\\')
		if next < 0 {
			break
		}
		i += next
		if i+1 >= len(item) {
			return false
		}
		end := i + 2
		replacement := ""
		switch item[i+1] {
		case '/':
			replacement = "/"
		case 'u':
			end = i + 6
			if end > len(item) {
				return false
			}
			switch string(item[i+2 : end]) {
			case "003c", "003C":
				replacement = "<"
			case "003e", "003E":
				replacement = ">"
			case "0026":
				replacement = "&"
			case "2028":
				replacement = "\u2028"
			case "2029":
				replacement = "\u2029"
			default:
				return false
			}
		}
		if replacement != "" {
			if !match(item[last:i]) || !match([]byte(replacement)) {
				return false
			}
			last = end
		}
		i = end
	}
	return match(item[last:]) && position == len(normalized)
}
