package anticyber

import (
	"slices"
	"strings"
	"testing"

	"github.com/codex2api/security/promptfilter"
)

func TestFoldedMarkersKeepReferenceCounts(t *testing.T) {
	inputs := []string{"", "继续", "本机验证通过后告诉我", strings.Repeat("x", 4096)}
	for _, w := range jailbreakWrapperMarkers {
		inputs = append(inputs, w.anchors...)
		inputs = append(inputs, strings.ToUpper(strings.Join(w.anchors, " ")))
	}
	for i, text := range inputs {
		folded := foldWidthAndCase(promptfilter.StripSystemNotice(text))
		var want []string
		for _, w := range jailbreakWrapperMarkers {
			n := 0
			for _, a := range w.anchors {
				if strings.Contains(folded, foldWidthAndCase(a)) {
					n++
				}
			}
			if w.kind == "fake_ctf_crack" && n >= 2 || w.kind != "fake_ctf_crack" && n >= 1 {
				want = append(want, w.kind)
			}
		}
		if _, got, _ := unwrapInput(text); !slices.Equal(want, got) {
			t.Fatalf("case %d: kinds changed from %v to %v", i, want, got)
		}
	}
}
