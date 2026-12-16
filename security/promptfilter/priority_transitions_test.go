package promptfilter

import (
	"fmt"
	"maps"
	"math/rand"
	"strings"
	"testing"
)

func TestBuiltinPriorityTableMatchesEverySparseTransition(t *testing.T) {
	a := builtinDecodedSafetyPriorityScanner().hintIndex.automaton
	if a == nil || a.dense == nil {
		t.Fatal("missing stock table")
	}
	d := a.dense
	if len(d.rows) != len(a.nodes) || len(d.rows) > maxPriorityStates {
		t.Fatal("table size")
	}
	sparse := *a
	sparse.dense = nil
	sparse.firstRow = nil
	sparse.firstTransitions = nil
	for state := range a.nodes {
		for b := range 256 {
			got := d.rows[state][d.column[b]]
			want := sparse.advance(state, byte(b))
			if int(got&^priorityOutput) != want || (got&priorityOutput != 0) != (len(a.nodes[want].outputs) > 0) {
				t.Fatalf("transition %d + %d", state, b)
			}
		}
	}
	var all strings.Builder
	for _, p := range a.nodes {
		for _, s := range p.outputs {
			all.WriteString(s)
			all.WriteByte(' ')
		}
	}
	checkHintNormalization(t, a, &sparse, strings.Repeat(all.String(), 3))
	rng := rand.New(rand.NewSource(99784))
	for range 95 {
		buf := make([]byte, rng.Intn(2048))
		_, _ = rng.Read(buf)
		checkHintNormalization(t, a, &sparse, all.String()[:min(512, all.Len())]+"\t\x60\x60\x60\x00中文"+string(buf))
	}
	if got := stockPriorityAutomaton(map[string]struct{}{"other": {}}); got != nil {
		t.Fatal("different vocabulary reused a table")
	}
}

func TestPriorityTableBoundsAndCustomPolicy(t *testing.T) {
	if buildPriorityTransitions(&decodedSafetyHintAutomaton{nodes: make([]decodedSafetyHintNode, maxPriorityStates+1)}) != nil {
		t.Fatal("state budget exceeded")
	}
	words := map[string]struct{}{}
	for i := range 128 {
		words[string(byte(i))] = struct{}{}
	}
	if buildPriorityTransitions(newDecodedSafetyHintAutomaton(words)) != nil {
		t.Fatal("alphabet budget exceeded")
	}
	cfg := RecommendedConfig()
	cfg.Enabled = true
	cfg.SensitiveWords = "specific_member"
	cfg.CustomPatterns = []PatternConfig{{Name: "local_marker", Pattern: "local_marker", Weight: 97, Strict: true}}
	cfg.DisabledPatterns = []string{"not_a_rule"}
	engine, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := engine.decodedPriorityScanner.hintIndex.automaton
	if a == nil || a.dense != nil || a == builtinDecodedSafetyPriorityScanner().hintIndex.automaton {
		t.Fatal("custom policy did not retain private index")
	}
	got := a.matchNormalizedSource("item SPECIFIC_MEMBER")
	if _, ok := got["specific_member"]; !ok {
		t.Fatal("missing custom term")
	}
}

func TestCompactCandidateRandomBoundaries(t *testing.T) {
	rng := rand.New(rand.NewSource(21112))
	spaces := []string{"", " ", "-", "\u200b", "\u3000", "/", "\r\n", "X", ".", "\xff"}
	var samples []minorSafetyCompactSourcePair
	for _, pairs := range minorSafetyCompactSourcePairs {
		samples = append(samples, pairs...)
	}
	for i := range 5000 {
		s := samples[i%len(samples)].value
		var text strings.Builder
		fmt.Fprintf(&text, "Sample %d%s", i, spaces[rng.Intn(len(spaces))])
		for j := range len(s) {
			if rng.Intn(5) == 0 {
				text.WriteString(spaces[rng.Intn(len(spaces))])
			}
			text.WriteByte(s[j])
		}
		if rng.Intn(2) == 0 {
			text.WriteByte('X')
		}
		probe := text.String()
		if want := oldCompactCandidateForTest(probe); want != minorSafetyShouldInspectCompact(probe) {
			t.Fatalf("mismatch in sample %d", i)
		}
	}
}

func FuzzPriorityTransitionEquivalence(f *testing.F) {
	a := builtinDecodedSafetyPriorityScanner().hintIndex.automaton
	sparse := *a
	sparse.dense = nil
	f.Add("CODE\n\u00a0Build\n\tstages:\x00工具")
	f.Add("generated input format \x60\x60\x60测试\xff")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 128<<10 {
			t.Skip()
		}
		if !maps.Equal(sparse.match(originalScanNormalization(s)), a.matchNormalizedSource(s)) {
			t.Fatal("normalized hint set changed")
		}
		if oldCompactCandidateForTest(s) != minorSafetyShouldInspectCompact(s) {
			t.Fatal("compact decision changed")
		}
	})
}
