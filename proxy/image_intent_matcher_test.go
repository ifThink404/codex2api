package proxy

import (
	"math/rand"
	"strings"
	"testing"
)

func TestStreamingImageIntentMatchesOriginal(t *testing.T) {
	// The original short-text implementation is the compatibility oracle.
	check := func(text string) {
		t.Helper()
		normalized := normalizeImageIntentText(text)
		want := normalized != "" && !containsAnyPhrase(normalized, imageIntentFalsePositivePhrases) && containsAnyPhrase(normalized, imageIntentPositivePhrases)
		if got := imageIntentPhrases.matches(text); got != want {
			t.Fatalf("different routing for %q: %t vs %t", text, got, want)
		}
	}
	separators := []string{" ", ",", "\t", "　", "::", "\"", "'", "\n", "?!", "。", "！，", "：；", "，\n", "?", "...", "\u2009", "\u00a0", string([]byte{0xff})}
	all := append(append([]string{}, imageIntentPositivePhrases...), imageIntentFalsePositivePhrases...)
	check("")
	check("some text without an image request")
	for _, phrase := range all {
		for _, sep := range separators {
			text := strings.ReplaceAll(strings.ToUpper(phrase), " ", sep)
			check(strings.Repeat("a", 519) + sep + text + sep)
			check(text + sep + "draw a")
			check("draw a" + sep + text)
		}
	}
	rng := rand.New(rand.NewSource(1378))
	for range 2000 {
		var b strings.Builder
		for i := 0; i < 5; i++ {
			b.WriteString(separators[rng.Intn(len(separators))])
			b.WriteString(all[rng.Intn(len(all))])
		}
		check(b.String())
	}
}
