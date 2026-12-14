package promptfilter

import "strings"

// noticeAnchorTable searches the already normalized text for exactly the same
// substrings as a loop over strings.Contains. No case, whitespace or fragment
// rules are folded into this index. It is built once at startup.
type noticeAnchorTable struct {
	width      int
	shift      [65536]uint8
	candidates map[uint16][]string
	linear     []string
}

func anchorPair(s string, end int) uint16 {
	return uint16(s[end-1])<<8 | uint16(s[end])
}

func newNoticeAnchorTable(anchors []string) *noticeAnchorTable {
	t := &noticeAnchorTable{width: 16, candidates: make(map[uint16][]string)}
	for _, s := range anchors {
		t.width = min(t.width, len(s))
	}
	if t.width < 3 {
		t.linear = anchors
		return t
	}
	// Index a fixed-width prefix, including for longer anchors. For a
	// mismatched pair, the rightmost position in ANY prefix determines
	// the earliest possible next start. Never skip overlapping matches.
	for k := range t.shift {
		t.shift[k] = uint8(t.width - 1)
	}
	for _, s := range anchors {
		for end := 1; end < t.width; end++ {
			k := anchorPair(s, end)
			t.shift[k] = min(t.shift[k], uint8(t.width-1-end))
		}
		k := anchorPair(s, t.width-1)
		t.candidates[k] = append(t.candidates[k], s)
	}
	return t
}

func (t *noticeAnchorTable) contains(s string) bool {
	if t.width < 3 {
		for _, a := range t.linear {
			if strings.Contains(s, a) {
				return true
			}
		}
		return false
	}
	for end := t.width - 1; end < len(s); {
		k := anchorPair(s, end)
		if d := int(t.shift[k]); d != 0 {
			end += d
			continue
		}
		for _, a := range t.candidates[k] {
			if strings.HasPrefix(s[end-t.width+1:], a) {
				return true
			}
		}
		end++
	}
	return false
}
