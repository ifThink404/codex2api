package upstreamprivacy

import (
	"strings"

	"github.com/tidwall/gjson"
)

// PrivateErrorRoute is only for protocol error fields, never model/tool text.
// ASCII matching avoids a lowercase allocation on ordinary errors.
func PrivateErrorRoute(value string) bool {
	for i := 0; i < len(value); i++ {
		if privateErrorMarkerLen(value[i:]) != 0 {
			return true
		}
	}
	return false
}

// ErrorText replaces private route words only inside already identified error
// fields. It preserves the rest of the cause and code suffix, never examines
// model/tool payloads, and returns the original string without allocation when
// no replacement is needed. Long phrases must win over their shorter prefix.
func ErrorText(value string) string {
	var out strings.Builder
	start := 0
	for i := 0; i < len(value); {
		n := privateErrorMarkerLen(value[i:])
		if n == 0 {
			i++
			continue
		}
		if out.Cap() == 0 {
			out.Grow(len(value) + len("codex"))
		}
		out.WriteString(value[start:i])
		out.WriteString("codex")
		i += n
		start = i
	}
	if start == 0 {
		return value
	}
	out.WriteString(value[start:])
	return out.String()
}

func privateErrorMarkerLen(value string) int {
	if len(value) == 0 {
		return 0
	}
	switch value[0] {
	case 's', 'S', 'c', 'C', '\\':
	default:
		return 0
	}
	if n := errorFoldPrefix(value, "subscription"); n > 0 {
		if suffix := errorSeparatedSuffix(value[n:], "sharing"); suffix > 0 {
			return n + suffix
		}
		return n
	}
	if n := errorFoldPrefix(value, "chatpass"); n > 0 {
		if suffix := errorSeparatedSuffix(value[n:], "v2"); suffix > 0 {
			return n + suffix
		}
	}
	for _, marker := range []string{"siwc", "swic"} {
		if n := errorFoldPrefix(value, marker); n > 0 {
			return n
		}
	}
	return 0
}

func errorSeparatedSuffix(value, suffix string) int {
	i := 0
	for i < len(value) {
		b, n := errorASCII(value[i:])
		if b != '_' && b != '-' && b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			break
		}
		i += n
	}
	if n := errorFoldPrefix(value[i:], suffix); n > 0 {
		return i + n
	}
	return 0
}

func errorFoldPrefix(value, prefix string) int {
	i := 0
	for j := 0; j < len(prefix); j++ {
		if i >= len(value) {
			return 0
		}
		b, n := errorASCII(value[i:])
		if b|0x20 != prefix[j] {
			return 0
		}
		i += n
	}
	return i
}

// JSON fields normally arrive decoded. Also recognize literal Unicode escapes
// in nested/serialized diagnostic strings without decoding unrelated content.
func errorASCII(value string) (byte, int) {
	if len(value) >= 6 && value[0] == '\\' && (value[1] == 'u' || value[1] == 'U') && value[2:4] == "00" {
		hex := func(b byte) int {
			if b >= '0' && b <= '9' {
				return int(b - '0')
			}
			if b|0x20 >= 'a' && b|0x20 <= 'f' {
				return int((b|0x20)-'a') + 10
			}
			return -1
		}
		hi, lo := hex(value[4]), hex(value[5])
		if hi >= 0 && lo >= 0 {
			return byte(hi*16 + lo), 6
		}
	}
	return value[0], 1
}

// PrivateErrorValue also handles escaped strings and nested error details.
func PrivateErrorValue(value gjson.Result, depth int) bool {
	if depth >= 64 {
		return true
	}
	if !value.IsObject() && !value.IsArray() {
		return PrivateErrorRoute(value.String())
	}
	found := false
	value.ForEach(func(key, child gjson.Result) bool {
		found = PrivateErrorRoute(key.String()) || PrivateErrorValue(child, depth+1)
		return !found
	})
	return found
}
