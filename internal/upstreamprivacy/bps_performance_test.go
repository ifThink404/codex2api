package upstreamprivacy

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
)

func TestAddressPrefilterSkipsOrdinaryCodeWithoutCopy(t *testing.T) {
	for _, text := range []string{
		`{"delta":"b中文 /\" ordinary output hidden\""}`,
		`{"delta":"\\u0062bogus %62banana /\\u0062ogus"}`,
		strings.Repeat(`{"delta":"b中文 /\" ordinary code; "}`, 2000),
	} {
		for _, rule := range addressRules {
			if rule.mayMatch(text) {
				t.Fatal("ordinary code incorrectly entered the private-address regexp")
			}
		}
		raw := []byte(text)
		out := Bytes(raw)
		if !bytes.Equal(out, raw) || &out[0] != &raw[0] {
			t.Fatal("unchanged ordinary output was copied or changed")
		}
		if allocations := testing.AllocsPerRun(10, func() { _ = Bytes(raw) }); allocations != 0 {
			t.Fatalf("no-match privacy boundary allocated: %v", allocations)
		}
	}
}

func TestAddressPrefilterPreservesEncodedAndUnicodeMatches(t *testing.T) {
	rules := append(append([]literalRule{}, addressRules...), sourceRules...)
	// K and S have non-ASCII SimpleFold variants; future rules starting with
	// these letters must retain the regexp path too.
	rules = append(rules, newLiteralRule("key", "value"), newLiteralRule("secret", "public"))
	rng := rand.New(rand.NewSource(47))
	for _, rule := range rules {
		original := rule
		original.asciiStart = false
		inputs := []string{"", "普通中文响应 without an address", "hello bps text", "Key", "ſecret", "bpſ.openai.com", "baſispoints", string([]byte{255, 'b', 'p', 's', '.', 'o', 'p', 'e', 'n', 'a', 'i', '.', 'c', 'o', 'm'}), strings.Repeat("normal output. ", 2048)}
		for range 200 {
			var text strings.Builder
			text.WriteString("前缀-{")
			for _, variants := range rule.forms {
				variant := variants[rng.Intn(len(variants))]
				if rng.Intn(2) == 0 {
					variant = strings.ToUpper(variant)
				}
				text.WriteString(variant)
			}
			text.WriteString("}-后缀")
			inputs = append(inputs, text.String())
		}
		for _, input := range inputs {
			if got, want := rule.text(input), original.text(input); got != want {
				t.Fatalf("rule %q input %q: got %q, want %q", rule.literal, input, got, want)
			}
		}
	}
}

func FuzzAddressPrefilter(f *testing.F) {
	for _, input := range []string{"hello", "bpſ.openai.com", "https://BPS.openai.com/basispoints/api", `b\u0070s%2eopenai.com`, `\\u0062ps.openai.com`, "中文", "Key", "ſecret"} {
		f.Add(input)
	}
	f.Fuzz(func(t *testing.T, input string) {
		for _, rule := range append(addressRules, sourceRules...) {
			original := rule
			original.asciiStart = false
			if got, want := rule.text(input), original.text(input); got != want {
				t.Fatalf("input %q: got %q, want %q", input, got, want)
			}
		}
	})
}

func TestAddressPrefilterSkipsOrdinaryJSONEscapes(t *testing.T) {
	for _, input := range []string{`{"delta":"{\"query\":\"cache\"}\n"}`, `"path":"C:\\work\\src"`, `"text":"100% done %20 \u4e2d\u6587"`} {
		for _, rule := range addressRules {
			if rule.mayMatch(input) {
				t.Fatalf("ordinary JSON unexpectedly requires %q regexp: %s", rule.literal, input)
			}
		}
	}
}
