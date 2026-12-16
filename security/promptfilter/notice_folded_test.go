package promptfilter

import (
	"math/rand"
	"strings"
	"testing"
)

func TestNoticeFoldedChunkParity(t *testing.T) {
	check := func(s string) {
		t.Helper()
		want := systemNoticeLookup.contains(normalizeSystemNoticeText(s))
		if got := systemNoticeLookup.containsNormalized(s); got != want {
			t.Fatalf("mismatch len=%d want=%t", len(s), want)
		}
	}
	rng := rand.New(rand.NewSource(6332))
	for i, v := range systemNoticeAnchors {
		a := strings.ToUpper(v)
		if i%2 == 0 {
			a = strings.ReplaceAll(a, " ", "\t\u3000\r\n ")
		}
		for _, n := range []int{0, 1, 3, 13, len(a) / 2, max(0, len(a)-1)} {
			prefix := strings.Repeat("x", max(0, noticeFoldWindow-3-n))
			check(prefix + a + "y")
			if n <= len(a) {
				check(prefix + a[:n] + "\x00" + a[n:])
			}
		}
	}
	for _, s := range []string{"active packages: 20. review time per step: 6 seconds.\n", "编译完毕　日志", "\n\t \f\v\u00a0", "\x00\x80\xfe\xed\xa0\x80", "世界\nKßİΣςſÅ"} {
		check(strings.Repeat(s, 2000))
	}
	for range 240 {
		b := make([]byte, 4096+rng.Intn(20000))
		rng.Read(b)
		if rng.Intn(2) == 1 {
			copy(b[3880:], systemNoticeAnchors[rng.Intn(len(systemNoticeAnchors))])
		}
		check(string(b))
	}
}

func TestNoticeFoldedLargeAllocation(t *testing.T) {
	s := strings.Repeat("test active targets.\n", 12000)
	if n := testing.AllocsPerRun(5, func() {
		if systemNoticeLookup.containsNormalized(s) {
			t.Fatal("false match")
		}
	}); n != 0 {
		t.Fatalf("large candidate used %v allocs", n)
	}
}

func FuzzNoticeFoldedChunkParity(f *testing.F) {
	for i, s := range []string{"stage completed", "一  二　 3\n", "\x00\xffΩ\t", "ĀKİǰ\u2007", "active targets"} {
		f.Add(s, uint16(i*53), uint16(0))
	}
	f.Fuzz(func(t *testing.T, noise string, choice uint16, offset uint16) {
		if len(noise) > 2048 {
			return
		}
		prefix := strings.Repeat("B", noticeFoldWindow-3-int(offset%512))
		anchor := systemNoticeAnchors[int(choice)%len(systemNoticeAnchors)]
		if choice%2 == 0 {
			anchor = strings.ToUpper(anchor)
		}
		if choice%3 == 0 {
			anchor = strings.ReplaceAll(anchor, " ", "\n\u00a0\t")
		}
		if offset%3 == 0 {
			anchor = ""
		}
		s := prefix + noise + anchor + noise + "end"
		if systemNoticeLookup.containsNormalized(s) != systemNoticeLookup.contains(normalizeSystemNoticeText(s)) {
			t.Fatal("normalized notice match changed across window boundary")
		}
	})
}
