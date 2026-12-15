package proxy

import (
	"unicode"
	"unicode/utf8"
)

// The two fixed phrase lists are checked against the same normalized text.
// Build one Aho-Corasick automaton once. A negative match always wins, even
// if it occurs after a positive one. There is no per-request state here.
type imageIntentNode struct {
	next               [256]uint32
	positive, negative bool
}
type imageIntentMatcher []imageIntentNode

var imageIntentPhrases = buildImageIntentMatcher()

func buildImageIntentMatcher() imageIntentMatcher {
	states := imageIntentMatcher{{}}
	for group, phrases := range [][]string{imageIntentPositivePhrases, imageIntentFalsePositivePhrases} {
		for _, phrase := range phrases {
			s := uint32(0)
			for i := 0; i < len(phrase); i++ {
				c := phrase[i]
				if states[s].next[c] == 0 {
					states[s].next[c] = uint32(len(states))
					states = append(states, imageIntentNode{})
				}
				s = states[s].next[c]
			}
			if group == 0 {
				states[s].positive = true
			} else {
				states[s].negative = true
			}
		}
	}
	queue := make([]uint32, 0, len(states))
	for _, to := range states[0].next {
		if to != 0 {
			queue = append(queue, to)
		}
	}
	fail := make([]uint32, len(states))
	for i := 0; i < len(queue); i++ {
		s := queue[i]
		for c, to := range states[s].next {
			fallback := states[fail[s]].next[c]
			if to == 0 {
				states[s].next[c] = fallback
				continue
			}
			fail[to] = fallback
			states[to].positive = states[to].positive || states[fallback].positive
			states[to].negative = states[to].negative || states[fallback].negative
			queue = append(queue, to)
		}
	}
	return states
}

// Stream the exact lower/replace/Fields/Join transformation. Defer a
// separator until a following non-space appears so leading and trailing
// spaces do not match phrases that require a word boundary.
func (m imageIntentMatcher) matches(text string) bool {
	var state uint32
	var positive, seen, separator bool
	feed := func(c byte) bool {
		state = m[state].next[c]
		positive = positive || m[state].positive
		return m[state].negative
	}
	for _, r := range text {
		switch r {
		case '，', '。', '！', '？', '；', '：', ',', '.', '!', '?', ';', ':', '"', '\'', 0x60:
			separator = seen
			continue
		}
		if unicode.IsSpace(r) {
			separator = seen
			continue
		}
		if separator {
			if feed(' ') {
				return false
			}
			separator = false
		}
		seen = true
		r = unicode.ToLower(r)
		if r < utf8.RuneSelf {
			if feed(byte(r)) {
				return false
			}
			continue
		}
		var tmp [utf8.UTFMax]byte
		n := utf8.EncodeRune(tmp[:], r)
		for _, c := range tmp[:n] {
			if feed(c) {
				return false
			}
		}
	}
	return positive
}
