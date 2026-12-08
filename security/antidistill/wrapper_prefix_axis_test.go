package antidistill

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func buildWrapper(t *testing.T, text string) WrapperResult {
	t.Helper()
	w := &WrapperBuilder{}
	_, err := w.Write([]byte(text))
	require.NoError(t, err)
	return w.Finalize()
}

// Padding a prompt past the wrapper scan cap used to remove the axis entirely.
// The leading content still identifies it, and however much is appended after
// that content the identity is the same.
func TestOversizeWrapperKeepsPrefixIdentity(t *testing.T) {
	lead := "<question>\n" + strings.Repeat("Rank these candidate answers by factual accuracy. ", 200) + "\n<answer>\n"
	require.Less(t, len(lead), maxWrapperScanBytes)

	whole := buildWrapper(t, lead+strings.Repeat("tail content. ", 20))
	require.False(t, whole.Oversize)
	require.Equal(t, [16]byte{}, whole.PrefixHash, "a wrapper read in full needs no prefix identity")

	var ids [][16]byte
	for _, pad := range []int{600, 2000, 20000} {
		res := buildWrapper(t, lead+strings.Repeat("filler sentence. ", pad))
		require.True(t, res.Oversize, "pad=%d must exceed the wrapper cap", pad)
		require.NotEqual(t, [16]byte{}, res.PrefixHash, "pad=%d must still be identifiable", pad)
		require.False(t, res.Eligible, "a truncated wrapper is not a whole one")
		ids = append(ids, res.PrefixHash)
	}
	for i := range ids[1:] {
		require.Equal(t, ids[0], ids[i+1], "padding length must not change the identity")
	}
	require.NotEqual(t, whole.Hash, ids[0], "a prefix must never collide with a whole wrapper")

	// Different leading content is a different cohort.
	other := buildWrapper(t, "<context>\n"+strings.Repeat("Unrelated preamble entirely. ", 900))
	require.True(t, other.Oversize)
	require.NotEqual(t, ids[0], other.PrefixHash)
}

// The cohort shares a template, but the people sending it may be an
// application's ordinary users, so the score alone must never quarantine them.
func TestWrapperPrefixNeedsCorroborationNotJustScore(t *testing.T) {
	cfg := compileConfig(scoringConfig())
	build := func(kind pipelineAxis, nonStream bool, vetoed bool) pipelineEval {
		st := &virtualPipelineState{}
		st.key = pipelineKey{context: 3, kind: kind, id: [16]byte{'p', 'f', 'x'}}
		st.metaBytes, st.metaTokens = 4096, 128
		for i := range 30 {
			o := pipelineOutcome{
				middleHash: uint64(i + 1), // distinct prompts: required by the strict gate
				prompt:     3200, cached: 0, completion: 2400, reasoning: 900,
				flags: makePipelineFlags(bucketEligible, false, false, true, !nonStream, vetoed,
					false, false, true, false, false),
			}
			st.push(o, testTime.Add(time.Duration(i)*time.Second).UnixNano(), cfg)
		}
		return st.evaluate(testTime.Add(31*time.Second).UnixNano(), cfg)
	}
	// Streaming traffic has no corroboration, so the score cannot act for it.
	streaming := build(axisWrapperPrefix, false, false)
	require.GreaterOrEqual(t, streaming.score, streaming.scoreThreshold, "the score itself is reached")
	require.False(t, streaming.enforceOK, "a shared template must not be quarantined on score alone")

	// Batch non-streaming harvesting is the shape the strict gate is for.
	require.True(t, build(axisWrapperPrefix, true, false).enforceOK)

	// Code, diffs and stack traces are what real work looks like.
	require.False(t, build(axisWrapperPrefix, true, true).enforceOK, "a vetoed cohort must never be quarantined")
}
