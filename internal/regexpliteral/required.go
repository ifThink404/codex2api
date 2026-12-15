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
	if root := necessary(tree, 0); root != nil {
		return &Requirement{re: re, root: root}
	}
	return nil
}

func necessary(r *syntax.Regexp, depth int) *condition {
	if depth > 32 {
		return nil
	}
	switch r.Op {
	case syntax.OpLiteral:
		if len(r.Rune) == 0 {
			return nil
		}
		return &condition{literal: fold(string(r.Rune))}
	case syntax.OpPlus, syntax.OpCapture, syntax.OpRepeat:
		if r.Op == syntax.OpRepeat && r.Min < 1 {
			return nil
		}
		return necessary(r.Sub[0], depth+1)
	case syntax.OpAlternate, syntax.OpConcat:
		node := &condition{any: r.Op == syntax.OpAlternate}
		for _, s := range r.Sub {
			child := necessary(s, depth+1)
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

// Map the whole Unicode SimpleFold cycle to one rune. This also broadens
// case-sensitive literals, which can only cause an extra regexp check.
func canonical(r rune) rune {
	if r < utf8.RuneSelf {
		if 'A' <= r && r <= 'Z' {
			return r + ('a' - 'A')
		}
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

func fold(s string) string { return strings.Map(canonical, s) }

func (c *condition) possible(s string) bool {
	if c.literal != "" {
		return strings.Contains(s, c.literal)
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
	return req.root.possible(v.folded)
}
