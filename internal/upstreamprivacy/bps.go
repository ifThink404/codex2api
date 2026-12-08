// Package upstreamprivacy removes private routing addresses at public response
// boundaries. Connection targets and local diagnostic records are unchanged.
package upstreamprivacy

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const host = "bps.openai.com"
const replacement = "chatgpt.com"

type literalRule struct {
	forms       [][]string
	parts       []*regexp.Regexp
	pattern     *regexp.Regexp
	replacement string
	literal     string
	asciiStart  bool
}

func newLiteralRule(source, replacement string) literalRule {
	result := make([][]string, len(source))
	for i := range source {
		b := source[i]
		result[i] = []string{string(b), fmt.Sprintf("%%%02x", b), fmt.Sprintf("%%25%02x", b), fmt.Sprintf("%%2525%02x", b)}
		for slashes := 1; slashes <= 8; slashes++ {
			result[i] = append(result[i], strings.Repeat(`\`, slashes)+fmt.Sprintf("u%04x", b))
			if b == '/' {
				result[i] = append(result[i], strings.Repeat(`\`, slashes)+"/")
			}
		}
	}
	parts := make([]*regexp.Regexp, len(result))
	for i, variants := range result {
		quoted := make([]string, len(variants))
		for j, value := range variants {
			quoted[j] = regexp.QuoteMeta(value)
		}
		parts[i] = regexp.MustCompile("(?i)(?:" + strings.Join(quoted, "|") + ")")
	}
	var pattern strings.Builder
	for _, part := range parts {
		pattern.WriteString(part.String())
	}
	literal := strings.ToLower(source)
	asciiStart := literal != ""
	for i := range literal {
		asciiStart = asciiStart && literal[i] < utf8.RuneSelf
	}
	if asciiStart {
		first := rune(literal[0])
		for folded := unicode.SimpleFold(first); folded != first; folded = unicode.SimpleFold(folded) {
			if folded >= utf8.RuneSelf {
				asciiStart = false
				break
			}
		}
	}
	return literalRule{forms: result, parts: parts, pattern: regexp.MustCompile(pattern.String()), replacement: replacement, literal: literal, asciiStart: asciiStart}
}

var addressRules = []literalRule{
	newLiteralRule("hidden.invalid/basispoints/api", "chatgpt.com/backend-api/codex"),
	newLiteralRule(host, replacement),
	newLiteralRule("/basispoints/api", "/backend-api/codex"),
}

// Source markers are only removed from provider-generated text, not caller
// tool arguments, schemas, opaque history, or authentication material.
var sourceRules = []literalRule{
	newLiteralRule("Basis Points", "AI Assistant"),
	newLiteralRule("basispoints", "upstreamapi"),
	newLiteralRule("bps_", "api_"),
}

// Preserve escape representation so JSON and embedded tool arguments remain
// valid. Stream callers must repartition replacements that change byte length.
func Text(value string) string {
	for _, rule := range addressRules {
		value = rule.text(value)
	}
	return value
}

func SourceText(value string) string {
	value = Text(value)
	for _, rule := range sourceRules {
		value = rule.text(value)
	}
	return value
}

func (rule literalRule) text(value string) string {
	if !rule.mayMatch(value) {
		return value
	}
	return rule.pattern.ReplaceAllStringFunc(value, func(match string) string {
		var result strings.Builder
		tokens := make([]string, 0, len(rule.parts))
		for _, part := range rule.parts {
			index := part.FindStringIndex(match)
			token := match[:index[1]]
			tokens = append(tokens, token)
			match = match[index[1]:]
		}
		for i := range rule.replacement {
			token := tokens[min(i, len(tokens)-1)]
			switch {
			case token[0] == '%':
				result.WriteString(token[:len(token)-2] + fmt.Sprintf("%02x", rule.replacement[i]))
			case token[0] == '\\':
				if token[len(token)-1] == '/' {
					if rule.replacement[i] == '/' {
						result.WriteString(token)
					} else {
						result.WriteString(token[:len(token)-1] + fmt.Sprintf("u%04x", rule.replacement[i]))
					}
				} else {
					result.WriteString(token[:len(token)-4] + fmt.Sprintf("%04x", rule.replacement[i]))
				}
			default:
				result.WriteByte(rule.replacement[i])
			}
		}
		return result.String()
	})
}

// Reject ordinary content without running the encoded-address regexp. An
// escape must encode the first letter of the rule before it can be a match;
// ordinary JSON quotes/newlines must not force three full regexp scans.
// This is only a necessary-condition check; the regexp remains authoritative.
func (rule literalRule) mayMatch(value string) bool {
	return literalMayMatch(rule, value)
}

func literalMayMatch[T string | []byte](rule literalRule, value T) bool {
	if !rule.asciiStart {
		return true
	}
	for i := 0; i < len(value); i++ {
		if asciiLower(value[i]) != rule.literal[0] && value[i] != '\\' && value[i] != '%' {
			continue
		}
		pos, matched := i, true
		for j := range len(rule.literal) {
			next := literalMatchCharacter(rule, value, pos, j)
			if next == pos {
				matched = false
				break
			}
			pos = next
		}
		if matched {
			return true
		}
	}
	return false
}

// Verify the entire literal before entering the regexp. A normal sequence
// such as b + Chinese text or slash + escaped quote is not address evidence.
// Match exactly the regexp's supported percent/Unicode escape forms and case
// folding, without decoding/copying the surrounding response or tool output.
func literalMatchCharacter[T string | []byte](rule literalRule, value T, pos, character int) int {
	if pos >= len(value) {
		return pos
	}
	expected := rule.literal[character]
	if asciiLower(value[pos]) == expected {
		return pos + 1
	}
	if value[pos] >= utf8.RuneSelf {
		var current rune
		var size int
		switch text := any(value).(type) {
		case string:
			current, size = utf8.DecodeRuneInString(text[pos:])
		case []byte:
			current, size = utf8.DecodeRune(text[pos:])
		}
		for folded := unicode.SimpleFold(current); folded != current; folded = unicode.SimpleFold(folded) {
			if folded == rune(expected) {
				return pos + size
			}
		}
	}
	if value[pos] == '\\' {
		encoded := rule.forms[character][0][0]
		end := pos
		for end < len(value) && value[end] == '\\' && end-pos < 8 {
			end++
		}
		if end < len(value) && expected == '/' && value[end] == '/' {
			return end + 1
		}
		if end+5 <= len(value) && asciiLower(value[end]) == 'u' && value[end+1] == '0' && value[end+2] == '0' && literalHexByte(value[end+3], value[end+4], encoded) {
			return end + 5
		}
	} else if value[pos] == '%' {
		encoded := rule.forms[character][0][0]
		end := pos + 1
		for depth := 0; depth <= 2 && end+2 <= len(value); depth++ {
			if literalHexByte(value[end], value[end+1], encoded) {
				return end + 2
			}
			if value[end] != '2' || value[end+1] != '5' {
				break
			}
			end += 2
		}
	}
	return pos
}

func literalHexByte(high, low, value byte) bool {
	const digits = "0123456789abcdef"
	return asciiLower(high) == digits[value>>4] && asciiLower(low) == digits[value&15]
}

func asciiLower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func Bytes(value []byte) []byte {
	for _, rule := range addressRules {
		if literalMayMatch(rule, value) {
			return []byte(Text(string(value)))
		}
	}
	return value
}

// Prefix identifies an unfinished private address, including mixed escaping.
// The longest supported literal needs fewer than 400 bytes of lookbehind.
func Prefix(value string) bool {
	for _, rule := range addressRules {
		if rule.prefix(value) {
			return true
		}
	}
	return false
}

func SourcePrefix(value string) bool {
	if Prefix(value) {
		return true
	}
	for _, rule := range sourceRules {
		if rule.prefix(value) {
			return true
		}
	}
	return false
}

func (rule literalRule) prefix(value string) bool {
	value = strings.ToLower(value)
	for _, variants := range rule.forms {
		if value == "" {
			return true
		}
		matched := false
		for _, original := range variants {
			form := strings.ToLower(original)
			if len(value) < len(form) && strings.HasPrefix(form, value) {
				return true
			}
			if strings.HasPrefix(value, form) {
				value = value[len(form):]
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return false
}
