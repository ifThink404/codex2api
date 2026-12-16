// Package regexpliteral derives necessary literal conditions for Go regexps.
// The original regexp is the only authority for matches and offsets.
package regexpliteral

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Requirement is immutable and bound to one compiled expression. A nil
// requirement never rules out a match.
type Requirement struct {
	re   *regexp.Regexp
	root *condition
}

type condition struct {
	literal  string
	any      bool
	children []*condition
}

// Compile is for ordinary regexp.Compile / regexp.MustCompile expressions.
// Keep optional or unsupported constructs unconstrained. Do not expand
// quantified or nested alternatives into a Cartesian product.
func Compile(re *regexp.Regexp) *Requirement {
	if re == nil || len(re.String()) > 8192 {
		return nil
	}
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return nil
	}
	if root := necessary(tree, 0, ""); root != nil {
		return &Requirement{re: re, root: root}
	}
	return nil
}

// adjacent is a suffix of a literal that must end immediately before r.
// syntax.Parse factors a common prefix, for example "fox|foggy" can be
// represented as "fo" followed by "x|ggy". Searching those fragments anywhere
// in a paragraph admits many spurious candidates. Carry at most two runes
// across that boundary, never across optional or intervening expressions.
func necessary(r *syntax.Regexp, depth int, adjacent string) *condition {
	if depth > 32 {
		return nil
	}
	switch r.Op {
	case syntax.OpLiteral:
		if len(r.Rune) == 0 {
			return nil
		}
		return &condition{literal: adjacent + fold(string(r.Rune))}
	case syntax.OpPlus, syntax.OpCapture, syntax.OpRepeat:
		if r.Op == syntax.OpRepeat && r.Min < 1 {
			return nil
		}
		return necessary(r.Sub[0], depth+1, adjacent)
	case syntax.OpAlternate, syntax.OpConcat:
		node := &condition{any: r.Op == syntax.OpAlternate}
		for i, s := range r.Sub {
			prefix := adjacent
			if !node.any && i > 0 {
				prefix = ""
				prev := r.Sub[i-1]
				if s.Op == syntax.OpAlternate && prev.Op == syntax.OpLiteral {
					suffix := prev.Rune[max(0, len(prev.Rune)-2):]
					prefix = fold(string(suffix))
				}
			}
			child := necessary(s, depth+1, prefix)
			if child == nil {
				if node.any {
					return nil
				}
				continue
			}
			node.children = append(node.children, child)
		}
		switch len(node.children) {
		case 0:
			return nil
		case 1:
			return node.children[0]
		}
		return node
	}
	return nil
}

// UncasedCJK is a fast negative check shared with the width normalizer.
// Verify the linked Unicode tables once so future case mappings fall back to
// the standard library automatically. U+3000 has special spacing semantics.
func UncasedCJK(r rune) bool {
	return 0x3000 < r && r <= 0x9fff && stableCJK
}

var stableCJK = func() bool {
	for r := rune(0x3001); r <= 0x9fff; r++ {
		if unicode.ToLower(r) != r || unicode.SimpleFold(r) != r {
			return false
		}
	}
	return true
}()

// Map the whole Unicode SimpleFold cycle to one rune. This also broadens
// case-sensitive literals, which can only cause an extra regexp check.
func canonical(r rune) rune {
	if r < utf8.RuneSelf {
		if 'A' <= r && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}
	if UncasedCJK(r) {
		return r
	}
	lowest := r
	for other := unicode.SimpleFold(r); other != r; other = unicode.SimpleFold(other) {
		lowest = min(lowest, other)
	}
	if lowest < utf8.RuneSelf {
		return canonical(lowest)
	}
	return lowest
}

func fold(s string) string {
	// ASCII text from the normalizer is usually already folded.
	for i := 0; i < len(s); i++ {
		if b := s[i]; b >= utf8.RuneSelf || b >= 'A' && b <= 'Z' {
			return strings.Map(canonical, s)
		}
	}
	return s
}

func (c *condition) possible(s *Text) bool {
	if c.literal != "" {
		return s.contains(c.literal)
	}
	for _, child := range c.children {
		if child.possible(s) == c.any {
			return c.any
		}
	}
	return !c.any
}

// Text is the read-only input of one synchronous group of tests. Reuse
// its folded form only within that input, never across messages or users.
type Text struct {
	original string
	folded   string
	probes   int
	triples  *tripleMask
}

// When many required literals share one large view, index all three-byte
// substrings once. A missing bit proves absence. Colliding entries still
// require an exact search, and every candidate still runs the original RE.
type tripleMask [256]uint64

func triple(s string) (byte, uint64) {
	v := uint32(s[0])*503 + uint32(s[1])*31 + uint32(s[2])
	return byte(v >> 6), uint64(1) << (v & 63)
}

func (v *Text) contains(lit string) bool {
	if len(lit) >= 3 && len(v.folded) >= 8<<10 {
		v.probes++
		if v.probes == 9 {
			m := new(tripleMask)
			for s := v.folded; len(s) >= 3; s = s[1:] {
				j, bit := triple(s)
				m[j] |= bit
			}
			v.triples = m
		}
		if v.triples != nil {
			for j := 0; j+3 <= len(lit); j++ {
				i, bit := triple(lit[j:])
				if v.triples[i]&bit == 0 {
					return false
				}
			}
		}
	}
	return strings.Contains(v.folded, lit)
}

// Possible returns false only when a literal required by every possible
// match is missing. Changing the text invalidates the folded form.
func (v *Text) Possible(s string, r *regexp.Regexp, req *Requirement) bool {
	if req == nil || r != req.re || len(s) < 2048 || len(s) > 1<<20 {
		return true
	}
	if v.original != s {
		*v = Text{original: s}
	}
	if v.folded == "" {
		if !utf8.ValidString(v.original) {
			return true
		}
		v.folded = fold(v.original)
	}
	return req.root.possible(v)
}
