package antidistill

import (
	"math/bits"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSimHashNormalizationAndThreeTokenShingles(t *testing.T) {
	words := "Analyze the individual ledger entries for each business day and reconcile the opening balance with the closing balance before applying the quarterly reporting rules."
	sim := PromptSimHash(words)
	require.NotZero(t, sim)
	require.Equal(t, sim, PromptSimHash(" \t"+strings.ReplaceAll(strings.ToUpper(words), " ", ",\n")+"!"))
	require.NotEqual(t, sim, PromptSimHash("rules reporting quarterly the applying before balance closing the with balance opening the reconcile and day business each for entries ledger individual the analyze"))
	require.Zero(t, PromptSimHash("two words"))
	require.NotZero(t, PromptSimHash("验证财务数据并调节余额"))
	require.Zero(t, testing.AllocsPerRun(100, func() { _ = PromptSimHash(words) }))

	// Streaming builder must match PromptSimHash across arbitrary byte boundaries
	// (including split UTF-8 ideographs) with zero allocations.
	mixed := "Analyze ledger entries 验证财务数据并调节余额 and reconcile quarterly rules!"
	wantMixed := PromptSimHash(mixed)
	require.NotZero(t, wantMixed)
	rawMixed := []byte(mixed)
	for _, step := range []int{1, 2, 3, 5, 11} {
		var sb SimHashBuilder
		for off := 0; off < len(rawMixed); off += step {
			end := min(off+step, len(rawMixed))
			_, _ = sb.Write(rawMixed[off:end])
		}
		require.Equal(t, wantMixed, sb.Sum64(), "step=%d", step)
	}
	var sepBuilder SimHashBuilder
	sepBuilder.WriteString("alpha beta")
	sepBuilder.Separate()
	sepBuilder.WriteString("gamma delta")
	require.Equal(t, PromptSimHash("alpha beta gamma delta"), sepBuilder.Sum64())
	require.Zero(t, testing.AllocsPerRun(100, func() {
		var sb SimHashBuilder
		_, _ = sb.Write(rawMixed[:13])
		_, _ = sb.Write(rawMixed[13:])
		_ = sb.Sum64()
	}))
}

func TestNearDuplicateGatesAndPromptQuarantine(t *testing.T) {
	base := strings.Repeat("Derive the integral under these constraints and explain each intermediate lemma for the requested proof. ", 4)
	a := requestFor("Mozilla/5.0", "203.0.113.7", base)
	a.PromptHash = "first-full-payload"
	a.PromptSimHash = 0x327a84fba9719600
	b := a
	b.PromptHash = "second-full-payload"
	b.PromptSimHash ^= 0b111
	require.Equal(t, 3, bits.OnesCount64(a.PromptSimHash^b.PromptSimHash))
	type variant struct {
		name  string
		edit  func(*RequestInput, *Config)
		match bool
	}
	for _, test := range []variant{
		{"three bits", func(_ *RequestInput, _ *Config) {}, true},
		{"four bits", func(in *RequestInput, _ *Config) { in.PromptSimHash ^= 8 }, false},
		{"20 percent", func(in *RequestInput, _ *Config) { in.PromptBytes = a.PromptBytes * 6 / 5 }, true},
		{"over 20 percent", func(in *RequestInput, _ *Config) { in.PromptBytes = a.PromptBytes*6/5 + 1 }, false},
		{"different model", func(in *RequestInput, _ *Config) { in.Model = "another-model" }, false},
		{"different system", func(in *RequestInput, _ *Config) { in.SystemPromptHash = "alternate-instructions" }, false},
		{"attachments", func(in *RequestInput, _ *Config) { in.HasAttachments = true }, false},
		{"disabled", func(_ *RequestInput, c *Config) { c.NearDuplicateEnabled = false }, false},
		{"distance zero", func(_ *RequestInput, c *Config) { c.NearDuplicateMaxDistance = 0 }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := blockConfig()
			current := b
			test.edit(&current, &cfg)
			e := NewEngine(cfg)
			for range 2 {
				d, h := e.BeginTurn(a)
				require.False(t, d.Blocked)
				e.FinishTurn(h, deliveredAt(a.Now))
			}
			d, _ := e.BeginTurn(current)
			require.Equal(t, test.match, d.Blocked)
			require.Equal(t, test.match, d.NearDuplicate)
			if test.match {
				require.Contains(t, d.Signals, "near_duplicate_rollout")
				require.Equal(t, "prompt", d.QuarantineScope)
				repeat, _ := e.BeginTurn(b)
				require.True(t, repeat.Quarantined)
				require.True(t, repeat.NearDuplicate)
				require.Contains(t, repeat.Signals, "prompt_duplicate_quarantine_active")
				require.Empty(t, e.StatsSnapshot(testTime).ActiveQuarantines)
			}
		})
	}
	e := NewEngine(blockConfig())
	a.SessionID, b.SessionID = "resumed", "resumed"
	for _, in := range []RequestInput{a, b, a, b} {
		d, h := e.BeginTurn(in)
		require.False(t, d.Flagged)
		e.FinishTurn(h, deliveredAt(testTime))
	}
}

func TestFallbackFingerprintAndBoundedPromptSample(t *testing.T) {
	c := compileConfig(blockConfig())
	text := strings.Repeat("Here are several different technical details of the question. ", 5)
	p := prepareRequest(requestFor("node", "203.0.113.5", text), c)
	q := prepareRequest(requestFor("node", "203.0.113.5", strings.ToUpper(strings.ReplaceAll(text, " ", "   "))), c)
	require.Equal(t, p.prompt.digest, q.prompt.digest)
	require.Equal(t, p.prompt.sim, q.prompt.sim)
	require.NotZero(t, p.prompt.sim)
	e := NewEngine(blockConfig())
	long := strings.Repeat("x", 500<<10) + " MODEL DISTILLATION"
	for i := 0; i < 5; i++ {
		in := requestFor("Mozilla/5.0", "172.19.0.1", long+string(rune('A'+i)))
		d, _ := e.BeginTurn(in)
		require.Empty(t, d.PromptHash, "a bounded prefix is not a full-payload identity")
		require.NotContains(t, d.Signals, "distillation_prompt_marker")
		require.False(t, d.Blocked)
		in.PromptHash = string(rune('A' + i))
		d = e.Evaluate(in)
		require.NotEmpty(t, d.PromptHash)
		require.False(t, d.Blocked, "different full payloads sharing a 4 KiB prefix")
	}
}

func TestMarkerPrefilterCoversRegexAlternatives(t *testing.T) {
	texts := []string{"knowledge distillation", "distilling responses", "model distillation", "distill reasoning", "模型蒸馏", "知识蒸馏", "蒸馏数据", "蒸馏样本", "diſtilling reasoning"}
	for _, suffix := range []string{"dataset", "data", "corpus", "examples", "sample", "pairs", "trajectories", "traces"} {
		texts = append(texts, "Generate RLHF "+suffix, "produce synthetic "+suffix)
	}
	for _, suffix := range []string{"training", "sft", "dpo", "fine-tuning", "finetune", "dataset"} {
		texts = append(texts, "PaRqUeT sources for "+suffix)
	}
	for _, suffix := range []string{"数据集", "训练数据", "样本", "语料", "问答对", "轨迹"} {
		texts = append(texts, "采集RLHF"+suffix, "构造偏好"+suffix)
	}
	for _, s := range texts {
		require.True(t, distillationPromptPattern.MatchString(s), s)
		require.True(t, maybeMatchesDistillationMarker(s), s)
	}
	require.False(t, maybeMatchesDistillationMarker(strings.Repeat("inspect method calls ", 195)))
}
