package promptfilter

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/codex2api/internal/jsonview"
)

// noticeAnchorTable searches the already normalized text for exactly the same
// substrings as a loop over strings.Contains. No case, whitespace or fragment
// rules are folded into this index. It is built once at startup.
type noticeAnchorTable struct {
	width      int
	longest    int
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
		t.longest = max(t.longest, len(s))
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

const noticeFoldWindow = 8 << 10

// containsNormalized is equivalent to contains(normalizeSystemNoticeText(s)).
// Many small tool results can each need a separate, bounded notice check.
// Fold large candidates into a fixed scratch window instead of allocating
// their entire normalized text. Keep the longest possible cross-window match.
func (t *noticeAnchorTable) containsNormalized(s string) bool {
	if len(s) < 4096 || t.width < 3 || t.longest < 3 || t.longest > noticeFoldWindow/2 {
		return t.contains(normalizeSystemNoticeText(s))
	}
	return t.containsNormalizedWindows(strings.TrimSpace(s))
}

// Keep the scratch space off the small-request stack. Callers have
// established that the overlap fits in half the scratch window.
func (t *noticeAnchorTable) containsNormalizedWindows(s string) bool {
	var buf [noticeFoldWindow]byte
	n := 0
	space := false
	for i := 0; i < len(s); {
		if n > len(buf)-utf8.UTFMax {
			if t.contains(jsonview.Borrow(buf[:n])) {
				return true
			}
			n = copy(buf[:], buf[n-(t.longest-1):n])
		}
		c := s[i]
		if c < utf8.RuneSelf {
			i++
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != ' ' && (c < '\t' || c > '\r') {
				buf[n] = c
				n++
				space = false
				continue
			}
		} else {
			r, size := utf8.DecodeRuneInString(s[i:])
			i += size
			if !unicode.IsSpace(r) {
				n += utf8.EncodeRune(buf[n:], unicode.ToLower(r))
				space = false
				continue
			}
		}
		if !space {
			buf[n] = ' '
			n++
			space = true
		}
	}
	return t.contains(jsonview.Borrow(buf[:n]))
}
