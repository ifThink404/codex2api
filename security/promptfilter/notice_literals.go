package promptfilter

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// The site's own notices consist only of quoted literals, (?i) folding and
// ASCII RE2 whitespace runs. Index the first two symbols and compare the
// original ordered alternatives directly. This does not process user regexes.
// Never store any part of the request in this immutable dictionary.
type noticeLiterals struct {
	ascii  [128 * 128]bool
	byPair map[[2]rune][][]rune
}

// ordered contains the same sorted keys as the reference regexp. When a
// prefix and the full text both match, the first alternative must win.
func newNoticeLiterals(ordered []string, raw map[string]string) *noticeLiterals {
	m := &noticeLiterals{byPair: make(map[[2]rune][][]rune, len(ordered))}
	for _, key := range ordered {
		s := raw[key]
		symbols := make([]rune, 0, len(s))
		for i := 0; i < len(s); {
			value, end := noticeSymbol(s, i)
			symbols = append(symbols, value)
			i = end
		}
		if len(symbols) < 2 || symbols[0] == ' ' || symbols[len(symbols)-1] == ' ' {
			panic("invalid fixed notice literal")
		}
		pair := [2]rune{symbols[0], symbols[1]}
		m.byPair[pair] = append(m.byPair[pair], symbols[2:])
		if pair[0] < 128 && pair[1] < 128 {
			m.ascii[pair[0]*128+pair[1]] = true
		}
	}
	return m
}

func noticeSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

func noticeSymbol(s string, i int) (rune, int) {
	c := s[i]
	if c < utf8.RuneSelf {
		if noticeSpace(c) {
			i++
			for i < len(s) && noticeSpace(s[i]) {
				i++
			}
			return ' ', i
		}
		return rune(asciiLower(c)), i + 1
	}
	r, size := utf8.DecodeRuneInString(s[i:])
	// ToLower alone misses special equivalence classes, e.g. long s.
	first := r
	for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
		first = min(first, next)
	}
	if first < 128 {
		first = rune(asciiLower(byte(first)))
	}
	return first, i + size
}

// find returns a byte range in the original text. Never normalize the
// surrounding payload or split a UTF-8 code point at a buffer boundary.
func (m *noticeLiterals) find(s string, from int) (int, int) {
	for i := from; i+1 < len(s); {
		if s[i] < 128 && s[i+1] < 128 {
			a, b := asciiLower(s[i]), asciiLower(s[i+1])
			if noticeSpace(b) {
				b = ' '
			}
			if !m.ascii[int(a)*128+int(b)] {
				i++
				continue
			}
		}
		a, next := noticeSymbol(s, i)
		if next == len(s) {
			break
		}
		b, after := noticeSymbol(s, next)
		candidates := m.byPair[[2]rune{a, b}]
	candidate:
		for _, rest := range candidates {
			pos := after
			for _, want := range rest {
				if pos >= len(s) {
					continue candidate
				}
				got, end := noticeSymbol(s, pos)
				if got != want {
					continue candidate
				}
				pos = end
			}
			return i, pos
		}
		i = next
	}
	return -1, -1
}

func (m *noticeLiterals) contains(s string) bool {
	start, _ := m.find(s, 0)
	return start >= 0
}

func (m *noticeLiterals) strip(s string) string {
	start, end := m.find(s, 0)
	if start < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for start >= 0 {
		b.WriteString(s[last:start])
		b.WriteByte('\n')
		last = end
		start, end = m.find(s, last)
	}
	b.WriteString(s[last:])
	return b.String()
}
