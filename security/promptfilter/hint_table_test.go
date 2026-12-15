package promptfilter

import (
	"fmt"
	"maps"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestFirstTransitionsAndStreamingNormalization(t *testing.T) {
	words := map[string]struct{}{}
	for _, word := range []string{"a", "as", "ass", "b", "bc", "bc d", "中文", "𐍈", "日历", "月", "会议室", "a b", "a c", "�", "abc日期"} {
		words[word] = struct{}{}
	}
	for i := 0; i < 360; i++ {
		words[fmt.Sprintf("%c%03d", rune(32+i%91), i)] = struct{}{}
	}
	a := newDecodedSafetyHintAutomaton(words)
	if len(a.firstTransitions) == 0 || len(a.firstTransitions) > 64 {
		t.Fatal("missing or unbounded fast rows")
	}
	sparse := *a
	sparse.firstRow = nil
	sparse.firstTransitions = nil
	for state := range a.nodes {
		for n := range 256 {
			if a.advance(state, byte(n)) != sparse.advance(state, byte(n)) {
				t.Fatalf("state %d byte %d", state, n)
			}
		}
	}
	for i := 0; i < 256; i++ {
		s := " AB\t\r\n a" + string([]byte{byte(i)}) + "B```A\u3000c中文\xff日历 "
		checkHintNormalization(t, a, &sparse, s)
	}
	rng := rand.New(rand.NewSource(1689))
	for range 512 {
		buf := make([]byte, rng.Intn(4096))
		_, _ = rng.Read(buf)
		checkHintNormalization(t, a, &sparse, string(buf))
	}
}
func checkHintNormalization(t *testing.T, a, sparse *decodedSafetyHintAutomaton, text string) {
	t.Helper()
	want := sparse.match(normalizeForScan(text))
	if !maps.Equal(want, a.matchNormalizedSource(text)) {
		t.Fatal("streamed hints differ from normalized text")
	}
	if !maps.Equal(sparse.matchNormalizedROT13Source(text), a.matchNormalizedROT13Source(text)) {
		t.Fatal("transformed hints differ")
	}
}

func TestColdEngineSharesOnlySameConfiguration(t *testing.T) {
	var configs [2]Config
	for i := range configs {
		configs[i] = DefaultConfig()
		configs[i].Enabled = true
		configs[i].Threshold = 61 + i
		configs[i].SensitiveWords = fmt.Sprintf("weekday%02d", i)
		key := engineCacheKey(configs[i])
		t.Cleanup(func() { engineCache.Delete(key) })
	}
	var wg sync.WaitGroup
	var all [16]*Engine
	start := make(chan struct{})
	for i := range all {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			engine, err := engineForConfig(configs[i%2])
			if err != nil {
				t.Errorf("build %d: %v", i, err)
			}
			all[i] = engine
		}()
	}
	close(start)
	wg.Wait()
	for i, e := range all {
		if e == nil || e != all[i%2] || e == all[1-i%2] {
			t.Fatalf("unexpected engine identity %d", i)
		}
	}
	for _, e := range all[:2] {
		p := e.decodedPriorityScanner
		ref := buildDecodedSafetyPriorityScanner(e.patterns)
		if p.retainAnyDecisionCandidate || p.decisionThreshold != DefaultThreshold ||
			!reflect.DeepEqual(p.patterns, ref.patterns) || strings.Join(p.sensitiveWords, ",") != strings.Join(e.sensitiveWords, ",") {
			t.Fatal("priority scanner no longer matches the independently compiled subset")
		}
	}
}
