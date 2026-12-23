package promptfilter

import (
	"math/rand"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func originalScanNormalization(text string) string {
	text = strings.ReplaceAll(text, "```", " ")
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return ' '
		}
		return unicode.ToLower(r)
	}, text)
	return strings.Join(strings.Fields(text), " ")
}

func TestOnePassScanNormalization(t *testing.T) {
	check := func(s string) {
		t.Helper()
		want, got := originalScanNormalization(s), normalizeForScan(s)
		if want != got {
			t.Fatalf("normalization changed for %.80q: %.80q / %.80q", s, want, got)
		}
	}
	for i := 0; i < 256; i++ {
		check(string([]byte{'A', byte(i), 'b', 0, 32, byte(i)}))
	}
	for _, s := range []string{"中文/Σςſ-K\u200b\u00a0\u3000", "\r\n\x00\t\u0085", "a\x60\x60\x60b\x60\x60\x60\x60\x60c", strings.Repeat(" x \t\r\nAbC\x60\x60\x60", 20000)} {
		check(s)
	}
	rng := rand.New(rand.NewSource(222))
	for range 500 {
		a := make([]byte, rng.Intn(4096))
		_, _ = rng.Read(a)
		check(string(a))
	}
}

// Independent first-letter path verifies that indexing never drops a
// candidate, including non-ASCII separators and fragment boundaries.
func oldCompactCandidateForTest(text string) bool {
	for start := 0; start < len(text); start++ {
		first := asciiLower(text[start])
		if first < 'a' || first > 'z' || start > 0 && isASCIIAlphaNumeric(text[start-1]) {
			continue
		}
		for _, pair := range minorSafetyCompactSourcePairs[first] {
			if _, ok := matchMinorSafetyFragmentedSource(text, start, pair); ok {
				return true
			}
		}
	}
	return false
}

func TestCompactCandidatePrefixEquivalence(t *testing.T) {
	for _, pairs := range minorSafetyCompactSourcePairs {
		for _, p := range pairs {
			for _, separator := range []string{"", ".", "\t", "\u200b", "\u3000", "\n.\u200f", "#", "/", "\xff", "\v"} {
				s := "a. " + p.value[:1] + separator + p.value[1:] + ", next"
				if oldCompactCandidateForTest(s) != minorSafetyShouldInspectCompact(s) {
					t.Fatalf("prefix changed for separator %q", separator)
				}
			}
		}
	}
}

func priorityWithoutReuseForTest(text string, chunkBytes, overlapBytes int, scanner decodedSafetyPriorityScanner) (int, string) {
	if text == "" {
		return 0, ""
	}
	if chunkBytes <= 0 {
		chunkBytes = DefaultGuardScanChunkBytes
	}
	// This pass only locates high-confidence evidence in text that would
	// otherwise be discarded. Larger windows amortize normalization and regex
	// setup while the configured overlap still protects cross-window phrases.
	if chunkBytes < MaxGuardScanChunkBytes {
		chunkBytes = MaxGuardScanChunkBytes
	}
	if overlapBytes <= 0 || overlapBytes >= chunkBytes {
		overlapBytes = DefaultGuardScanOverlapBytes
		if overlapBytes >= chunkBytes {
			overlapBytes = max(1, chunkBytes/16)
		}
	}
	priority := 0
	evidence := ""
	for start := 0; start < len(text); {
		end := min(start+chunkBytes, len(text))
		for end > start && end < len(text) && !utf8.RuneStart(text[end]) {
			end--
		}
		if end <= start {
			_, size := utf8.DecodeRuneInString(text[start:])
			if size <= 0 {
				break
			}
			end = min(start+size, len(text))
		}
		windowStart := max(0, start-overlapBytes)
		for windowStart < start && !utf8.RuneStart(text[windowStart]) {
			windowStart++
		}
		source := text[windowStart:end]
		matchedHints, unhinted := decodedSafetyPriorityMatchedHintsSource(source, scanner)
		if !unhinted && !decodedSafetyPriorityMatchedHintSetCanMatch(scanner, matchedHints) {
			start = end
			continue
		}
		normalized := normalizeForScan(source)
		candidatePriority, candidateEvidence := decodedSafetyPriorityNormalizedWithHints(normalized, scanner, matchedHints)
		if candidatePriority > priority || candidatePriority == priority && evidence == "" && candidateEvidence != "" {
			priority = candidatePriority
			evidence = candidateEvidence
		}
		start = end
	}
	return priority, evidence
}

func TestRepeatedWindowsKeepEvidenceIncludingUniqueTail(t *testing.T) {
	cfg := RecommendedConfig()
	cfg.Enabled = true
	cfg.CustomPatterns = []PatternConfig{{Name: "regression", Pattern: "specific[_ ]marker", Weight: 89, Strict: true}}
	scanner := decodedSafetyPriorityScannerForConfig(cfg)
	for _, piece := range []string{"data... ", "样本记录日 ", "specific_marker ", "ab\xff c"} {
		s := strings.Repeat(piece, MaxGuardScanChunkBytes*9/len(piece)+1) + " specific_marker"
		for _, overlap := range []int{1, DefaultGuardScanOverlapBytes, 4096} {
			want, ev := priorityWithoutReuseForTest(s, MaxGuardScanChunkBytes, overlap, scanner)
			got, evidence := scanPlainTextPriorityWithWindow(s, MaxGuardScanChunkBytes, overlap, scanner)
			if got != want || ev != evidence || got == 0 {
				t.Fatalf("priority after reuse %d, want %d; evidence same %v", got, want, evidence == ev)
			}
		}
	}
}

func TestValidPrefixHandlesInteriorAndTruncatedUTF8(t *testing.T) {
	reference := func(s string, n int) string {
		if n <= 0 {
			return ""
		}
		if n >= len(s) {
			return s
		}
		for n > 0 && !utf8.ValidString(s[:n]) {
			n--
		}
		return s[:n]
	}
	check := func(s string) {
		t.Helper()
		for i := -1; i <= len(s)+1; i++ {
			if safeUTF8Prefix(s, i) != reference(s, i) {
				t.Fatalf("prefix differs at byte %d in %x", i, s)
			}
		}
	}
	for _, s := range []string{"", "123", "中文🇨🇳测验", "\ufffd\xef\xbf\xbd其后", "before\xffafter", "a\xf0\x90\x90\xe0\xb2zz", "\x80\xff"} {
		check(s)
	}
	rng := rand.New(rand.NewSource(16))
	for range 160 {
		raw := make([]byte, rng.Intn(38)+1)
		rng.Read(raw)
		check("start\uFFFD" + string(raw) + "中文")
	}
	original := strings.Repeat("界", 16000)
	if safeUTF8Prefix(original+"\xff"+strings.Repeat("1", 80000), 102400) != original {
		t.Fatal("long prefix not retained")
	}
}

func BenchmarkValidPrefix(b *testing.B) {
	prefix := strings.Repeat("x", 32<<10)
	body := prefix + "\xff" + strings.Repeat("y", 64<<10)
	b.ReportAllocs()
	for b.Loop() {
		if safeUTF8Prefix(body, len(body)-1) != prefix {
			b.Fatal("prefix")
		}
	}
}

func TestDisabledInspectionDoesNotKeepEvidence(t *testing.T) {
	cfg := NormalizeConfig(Config{Mode: ModeBlock, Enabled: false, Threshold: 55})
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Repeat("ordinary 文字\n", 1<<18)
	body := []byte(`{"input":"` + strings.Repeat("x", 4<<20) + `"}`)
	for name, v := range map[string]Verdict{
		"body":     Inspect(body, "/v1/responses", cfg),
		"text":     InspectText(text, cfg),
		"engine":   e.InspectText(text),
		"budget":   e.InspectTextWithPerformanceBudget(text, 8192, cfg.Advanced.Guard.Performance),
		"precheck": e.inspectExactCurrentUserPrecheck(text, cfg.Advanced.Guard.Performance),
	} {
		if v.Action != ActionAllow || v.Enabled || v.Mode != cfg.Mode || v.Threshold != cfg.Threshold {
			t.Errorf("%s: disabled decision changed", name)
		}
		if v.TextPreview != "" || v.FullText != "" || v.ExtractedChars != 0 {
			t.Errorf("%s: kept evidence on disabled inspection", name)
		}
	}
	if allocs := testing.AllocsPerRun(10, func() {
		_ = e.InspectText(text)
		_ = e.InspectTextWithPerformanceBudget(text, 8192, cfg.Advanced.Guard.Performance)
	}); allocs != 0 {
		t.Errorf("disabled engine allocated %.0f times", allocs)
	}
}
