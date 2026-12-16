package promptfilter

import (
	"encoding/json"
	"math/rand"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNoticeLiteralsAgreeWithReference(t *testing.T) {
	check := func(m *noticeLiterals, re *regexp.Regexp, s string) {
		t.Helper()
		expected := re.ReplaceAllString(s, "\n")
		if got := m.strip(s); got != expected {
			t.Fatalf("mismatch input=%.100q got=%.100q want=%.100q", s, got, expected)
		}
		if m.contains(s) != re.MatchString(s) {
			t.Fatalf("candidate mismatch on %.100q", s)
		}
	}
	cases := []string{"ordinary output 避免误改", "\xFF\x00 \t\u212a", "x\n" + AntiReverseNotice200Message + "\nkeep this task"}
	for _, line := range strings.Split(AntiReverseNotice200Message, "\n") {
		variants := []string{line, strings.ToUpper(line), strings.ToLower(line), strings.ReplaceAll(line, " ", "\t\r\n\f "), strings.ReplaceAll(line, " ", "\u00a0")}
		for _, variant := range variants {
			cases = append(cases, "用户输入: "+variant+" unchanged\xFF")
		}
	}
	for _, s := range cases {
		check(systemNoticeFragments, systemNoticeFragmentRe, s)
	}
	raw := map[string]string{}
	var keys []string
	for _, s := range []string{"Small Key", "Small Keys", "S\\s+ TEST (one)", "King", "Σ κόσμε", "[a]   b", "你好中文", "hello", "he"} {
		k := noticeFlexiblePattern(s)
		keys = append(keys, k)
		raw[k] = s
	}
	sort.SliceStable(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	m := newNoticeLiterals(keys, raw)
	re := regexp.MustCompile("(?i)" + strings.Join(keys, "|"))
	rng := rand.New(rand.NewSource(123))
	parts := []string{"\xff", "\x80", "\n", " ", "\f", "\t", "\v", "ſmall KEYS", "Σ κόςμε", "ς κόσμε", "[A] B", "S\\s+ test (one)", "king", "hellohello", "你好中文"}
	for i := 0; i < 500; i++ {
		var b strings.Builder
		for range 30 {
			b.WriteString(parts[rng.Intn(len(parts))])
		}
		check(m, re, b.String())
	}
}

func TestLargeAttachmentReferenceDoesNotConsumeUserOrAuxiliaryBudget(t *testing.T) {
	for _, v := range []string{"dAtA:image/png;base64,ABCDEF", strings.Repeat("QUJD", 1<<18)} {
		body, _ := json.Marshal(map[string]any{"input": []any{map[string]any{"role": "user", "content": []any{
			map[string]string{"type": "input_image", "image_url": v},
			map[string]string{"type": "input_file", "file_id": "file_sample"},
			map[string]string{"type": "input_text", "text": "keep the caption"},
		}}}})
		env := BuildEnvelope(body, "/v1/responses", "gpt-6.3-astra", TransportHTTP, 98304)
		users, refs := env.SegmentsForOrigin(OriginCurrentUser), env.SegmentsForOrigin(OriginAttachmentRefs)
		if len(users) != 1 || users[0].Text != "keep the caption" || len(refs) != 1 || refs[0].Text != "file_sample" {
			t.Fatalf("wrong projection user=%d refs=%d", len(users), len(refs))
		}
	}
}
