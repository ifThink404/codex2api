package promptfilter

import (
	"math/rand"
	"strings"
	"testing"
)

func TestNoticeAnchorIndexAgreesWithOriginalSearch(t *testing.T) {
	// Use the old exhaustive substring search as an oracle, including overlaps
	// and UTF-8 byte boundaries. The initial raw candidate check stays separate.
	check := func(table *noticeAnchorTable, words []string, text string) {
		t.Helper()
		want := false
		for _, word := range words {
			if strings.Contains(text, word) {
				want = true
				break
			}
		}
		if got := table.contains(text); got != want {
			t.Fatalf("search mismatch on %d bytes, got %t", len(text), got)
		}
	}
	for i, s := range systemNoticeAnchors {
		for _, prefix := range []string{"", "x", "abcdefg", "周五\n", "#fragment:\t", "abcdefghijklmn"} {
			check(systemNoticeLookup, systemNoticeAnchors, prefix+s+"other")
		}
		check(systemNoticeLookup, systemNoticeAnchors, normalizeSystemNoticeText("note "+strings.ToUpper(s)+" end"))
		if len(s) > 1 {
			check(systemNoticeLookup, systemNoticeAnchors, s[:len(s)-1])
		}
		if i%5 == 0 {
			check(systemNoticeLookup, systemNoticeAnchors, strings.Repeat("review changes. ", 35)+s)
		}
	}
	rng := rand.New(rand.NewSource(8127))
	for _, set := range [][]string{nil, {""}, {"i", "ok"}, {"aaaaab", "baaab", "aabaa", "aabba"}, {"aaaa", "aaaaa", "aabaa", "aabacaaaaa"}, {"abc abc", "cba aac", "bba xcb"}} {
		idx := newNoticeAnchorTable(set)
		for j := 0; j < 1200; j++ {
			text := make([]byte, rng.Intn(90))
			for k := range text {
				text[k] = "aabbc "[rng.Intn(6)]
			}
			check(idx, set, string(text))
		}
	}
}
