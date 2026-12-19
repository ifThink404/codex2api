package regexpliteral

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

func TestLiteralIndexMatchesExactContains(t *testing.T) {
	var view Text
	rng := rand.New(rand.NewSource(16))
	for _, part := range []string{"ordinary strings and function calls. ", "测验ΣςſK\tİ⛺", "ABCCDEF", "\t\n", "source"} {
		text := strings.Repeat(part, 8255)
		r := regexp.MustCompile("(?i)unrelated_literal")
		req := Compile(r)
		if view.Possible(text, r, req) {
			t.Fatal("unexpected literal")
		}
		folded := fold(text)
		if view.triples != nil {
			t.Fatal("carried over another input's index")
		}
		for i := range 1500 {
			start := rng.Intn(len(folded) - 36)
			s := folded[start : start+rng.Intn(35)]
			if i%2 == 1 {
				s += string(rune(rng.Intn(6400)))
			}
			if got := view.contains(s); got != strings.Contains(folded, s) {
				t.Fatalf("inexact substring search at %d", i)
			}
		}
		if view.triples == nil {
			t.Fatal("large view never indexed")
		}
	}
	// A hash collision can at most trigger a real substring search.
	for i := range view.triples {
		view.triples[i] = ^uint64(0)
	}
	if view.contains("a-different-value") || !view.contains("source") {
		t.Fatal("index returned inexact result")
	}
}

func TestLiteralAdjacencyAndUnconstrainedBranches(t *testing.T) {
	prefix := strings.Repeat(" ", 9000)
	var view Text
	for _, item := range []struct{ expr, hit, miss string }{
		{`(?i)(?:fox|foggy)`, "FOgGy", "fo x ggy"},
		{`(?i)(?:desk|design)`, "deſK", "des k ign"},
		{`(?:云端传输|云端任务)`, "云端传输", "云端 传输 任务"},
	} {
		re := regexp.MustCompile(item.expr)
		req := Compile(re)
		if !re.MatchString(prefix+item.hit) || !view.Possible(prefix+item.hit, re, req) {
			t.Fatalf("lost hit for %s", item.expr)
		}
		if view.Possible(prefix+item.miss, re, req) {
			t.Fatalf("lost adjacency for %s", item.expr)
		}
	}
	for _, expr := range []string{`a(?:x|y|)`, `x(?:abc|[0-9]+)`, `z(?:(?:12|34)){0,2}`, `a(?:a?b|cc)`, `ab.?(xy|yz)`, `(ab|xy)(cd|x.)`, `(ab|xy)(?:[0-9]*|.?)`} {
		re := regexp.MustCompile(expr)
		req := Compile(re)
		for _, text := range []string{"a", "ab", "xycd", "ax", "x23", "z", "z1234", "ab xyz", "abxxy", "aab"} {
			if re.MatchString(prefix+text) && !view.Possible(prefix+text, re, req) {
				t.Fatalf("excluded a valid branch for %s", expr)
			}
		}
	}
}

func FuzzAdjacentLiteralBranches(f *testing.F) {
	for _, in := range []string{"short", "abc", "deſK", "中文", "Σς", "a.a", "🐿️"} {
		f.Add(in, "left", "right")
	}
	f.Fuzz(func(t *testing.T, prefix, left, right string) {
		if len(prefix)+len(left)+len(right) > 160 {
			t.Skip()
		}
		a, b, c := regexp.QuoteMeta(prefix), regexp.QuoteMeta(left), regexp.QuoteMeta(right)
		exp, err := regexp.Compile("(?i)(?:" + a + b + "|" + a + c + "|" + a + "(?:[0-9]+)?end)")
		if err != nil {
			t.Skip()
		}
		req := Compile(exp)
		var view Text
		pad := strings.Repeat(" ", 2049)
		for _, sample := range []string{prefix + left, prefix + right, prefix + "end", strings.ToUpper(prefix + right), strings.ToLower(prefix + left), prefix + "33END"} {
			s := pad + sample
			if !view.Possible(s, exp, req) && exp.MatchString(s) {
				t.Fatal("regular expression excluded by literal")
			}
		}
	})
}
