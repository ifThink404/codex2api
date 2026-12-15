package jsonview

import "strings"

// DecodeText takes the interior of a validated UTF-8 JSON string. Its result
// owns the decoded bytes. Uncommon escapes must go back to the caller's decoder:
// encoding/json and gjson differ on malformed surrogate pairs.
func DecodeText(text []byte) (string, bool) {
	s := Borrow(text)
	next := strings.IndexByte(s, '\\')
	if next < 0 {
		return string(text), true
	}
	return decodeEscaped(s, next)
}

// Input has no surrounding quotes, and next is the first backslash. Keep
// common protocol escapes in one allocation without interpreting UTF-16.
func decodeEscaped(text string, next int) (string, bool) {
	var out strings.Builder
	out.Grow(len(text))
	for next >= 0 {
		if next+1 >= len(text) {
			return "", false
		}
		out.WriteString(text[:next])
		c := text[next+1]
		consumed := 2
		switch c {
		case 'u':
			// Marshal's HTML escapes are common throughout tool output. Keep
			// surrogate pairs and other uncommon encodings on the caller's path.
			if next+6 > len(text) {
				return "", false
			}
			switch text[next+2 : next+6] {
			case "003c", "003C":
				c = '<'
			case "003e", "003E":
				c = '>'
			case "0026":
				c = '&'
			default:
				return "", false
			}
			consumed = 6
		case 'b':
			c = '\b'
		case 'f':
			c = '\f'
		case 'n':
			c = '\n'
		case 'r':
			c = '\r'
		case 't':
			c = '\t'
		case '/', '"', '\\':
		default:
			return "", false
		}
		out.WriteByte(c)
		text = text[next+consumed:]
		next = strings.IndexByte(text, '\\')
	}
	out.WriteString(text)
	return out.String(), true
}
