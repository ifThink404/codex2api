package regexpliteral

import (
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestCanonicalIsConstantOnEverySimpleFoldCycle(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if canonical(r) != canonical(unicode.SimpleFold(r)) {
			t.Fatalf("broken cycle for %U", r)
		}
	}
}

func TestNecessaryConditionsAreOneSided(t *testing.T) {
	prefix := strings.Repeat(" ", 4096)
	cases := []struct{ pattern, hit, miss string }{
		{`(?i)book\s+(one|three)`, "booK OnE", "one"},
		{`(?i)(?:first|second)[ \t]+term`, "firſt term", "first Sunday"},
		{`(?i)Σ(α|ω)?[0-9]+`, "ςω12", "az"},
		{`(?:甲乙|工作日)(?:安排|清单)`, "甲乙安排", "甲乙"},
		{`(?:ok|[0-9]*)day`, "day", "0303"},
		{`(A|B)+C(?:D)?`, "ABC", "ABD"},
		{`(?i)(?:abc){0,2}z`, "Z", "abc"},
		{`(?:dec|jan){2,3}`, "jandec", "april"},
		{`(?i)hello.*world`, "Hello to the WORLD", "Hello"},
	}
	var v Text
	for _, c := range cases {
		r := regexp.MustCompile(c.pattern)
		req := Compile(r)
		for _, text := range []string{prefix + c.miss, c.hit + prefix, prefix + c.hit, prefix + c.miss} {
			if r.MatchString(text) && !v.Possible(text, r, req) {
				t.Fatalf("missed %s", c.pattern)
			}
		}
		if !r.MatchString(prefix+c.hit) || r.MatchString(prefix+c.miss) {
			t.Fatalf("fixture %s", c.pattern)
		}
	}
	r := regexp.MustCompile(`abc.*def`)
	req := Compile(r)
	if v.Possible(prefix+"abc", r, req) {
		t.Fatal("missing required literal")
	}
	if !v.Possible(prefix+"abc", regexp.MustCompile("abc"), req) || !v.Possible(prefix+"\xff", r, req) || !v.Possible("short", r, req) || !v.Possible(prefix, r, nil) {
		t.Fatal("mismatched expressions and unsupported inputs must run the regexp")
	}
	alt := regexp.MustCompile(`(?:abc|[0-9])`)
	if !v.Possible(prefix+"5", alt, Compile(alt)) {
		t.Fatal("unconstrained alternative")
	}
}

func FuzzLiteralConditions(f *testing.F) {
	for _, s := range []string{"dates", "ſ", "K", "Σςσ", "中文", "\xff", "line\nfeed", "🗓", "aa.*([]", "a\x00", "日本語"} {
		f.Add(s, "ok", uint8(0))
	}
	f.Fuzz(func(t *testing.T, left, right string, choice uint8) {
		if len(left)+len(right) > 256 || !utf8.ValidString(left) || !utf8.ValidString(right) {
			t.Skip()
		}
		a, b := regexp.QuoteMeta(left), regexp.QuoteMeta(right)
		source := []string{`(?i)` + a + `(?:[0-9]+|.?|` + b + `)`, `(?:` + a + `|` + b + `)+`, `(?i)(?:abc|` + a + `)(?:` + b + `){0,2}`, `(?:` + b + `)?` + a, `(?:` + a + `)?[0-9]*|` + b, `(?is)` + a + `.*` + b}
		r, err := regexp.Compile(source[int(choice)%len(source)])
		if err != nil {
			t.Skip()
		}
		req := Compile(r)
		pad := strings.Repeat(" ", 2050)
		var v Text
		for _, s := range []string{left + right, strings.ToUpper(left) + "3" + strings.ToLower(right), right + left, strings.Map(unicode.SimpleFold, left+right)} {
			if !v.Possible(pad+s, r, req) && r.MatchString(pad+s) {
				t.Fatalf("inconsistent %q", r.String())
			}
		}
	})
}
