package antidistill

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// buildSkeleton runs the streaming builder the way the extractor does.
func buildSkeleton(t *testing.T, text string) (hash [16]byte, sim uint64, stable uint32, generic, oversize bool) {
	t.Helper()
	b := &SkeletonBuilder{}
	_, err := b.Write([]byte(text))
	require.NoError(t, err)
	hash, sim, stable, _, generic, oversize = b.Finalize()
	return
}

// A prompt padded past the scan cap must keep the identity of what was
// scanned, or padding alone removes the axis that groups a pipeline.
func TestOversizeSkeletonKeepsIdentity(t *testing.T) {
	lead := strings.Repeat("You translate release notes into terse bullet points. ", 120)
	require.Greater(t, len(lead), minTemplateSystemBytes)
	require.Less(t, len(lead), maxSkeletonScanBytes)

	whole, wholeSim, wholeStable, _, wholeOver := buildSkeleton(t, lead)
	require.False(t, wholeOver)
	require.NotEqual(t, [16]byte{}, whole)

	// Same leading instructions, three different amounts of padding past the cap.
	var hashes [][16]byte
	for _, pad := range []int{100, 400, 4000} {
		text := lead + strings.Repeat(" filler sentence number nine. ", pad)
		require.Greater(t, len(text), maxSkeletonScanBytes)
		h, sim, stable, generic, over := buildSkeleton(t, text)
		require.True(t, over, "pad=%d must exceed the scan cap", pad)
		require.False(t, generic)
		require.NotEqual(t, [16]byte{}, h, "pad=%d must still produce a skeleton hash", pad)
		require.NotZero(t, sim, "pad=%d must still produce a sim hash for near-duplicate grouping", pad)
		require.GreaterOrEqual(t, stable, uint32(minTemplateSystemBytes))
		hashes = append(hashes, h)
	}
	for i := range hashes[1:] {
		require.Equal(t, hashes[0], hashes[i+1], "padding length must not change the identity")
	}
	require.NotEqual(t, whole, hashes[0], "a truncated prompt must not collide with a whole one")
	require.NotZero(t, wholeSim)
	require.NotZero(t, wholeStable)
}

// The axis has to reach the pipeline layer, not just exist in the normalizer.
func TestOversizeSkeletonFormsPipelineAxis(t *testing.T) {
	for _, oversize := range []bool{false, true} {
		t.Run(fmt.Sprintf("oversize=%v", oversize), func(t *testing.T) {
			in := requestFor("Go-http-client/1.1", "172.17.0.1", "summarise this thread")
			in.APIKeyID = 7
			in.SystemSkeletonHash = [16]byte{'p', 'a', 'd', 'd', 'e', 'd', 1, 2, 3, 4, 5, 6, 7, 8, 9, 0}
			in.SystemStableBytes = 7160
			in.SystemStableTokens = 240
			in.SystemSkeletonOversize = oversize
			in.Now = testTime

			p := &preparedRequest{}
			p.populateVirtualPipelines(in)
			require.NotZero(t, p.vpCount, "a padded system prompt must still form an axis")
			require.Equal(t, axisSystemSkeleton, p.vpKeys[0].kind)
			require.NotZero(t, p.vpSecondAxisHash, "cross-key duplicate detection needs a second axis")
		})
	}
}

// The reported blind spot end to end: a shared-proxy pipeline whose system
// prompt is padded past the cap must still be scored and enforced.
func TestOversizePromptPipelineStillEnforces(t *testing.T) {
	cfg := blockConfig()
	cfg.VirtualPipelineMode = VirtualPipelineModeEnforce
	cfg.PipelineScoring.Enabled = true
	e := NewEngine(cfg)
	blocked := false
	for i := range 60 {
		at := testTime.Add(time.Duration(i) * 500 * time.Millisecond)
		in := requestFor("Go-http-client/1.1", "172.17.0.1", fmt.Sprintf("Summarise document %d.", i))
		in.APIKeyID = 7
		in.SystemSkeletonHash = [16]byte{'o', 'v', 'e', 'r', 's', 'i', 'z', 'e', 9, 8, 7, 6, 5, 4, 3, 2}
		in.SystemStableBytes = 7160
		in.SystemStableTokens = 240
		in.SystemSkeletonOversize = true
		in.Now = at
		d, h := e.BeginTurn(in)
		if d.Blocked {
			blocked = true
			break
		}
		e.FinishTurn(h, TurnOutcome{
			Now: at, Delivered: true, HasUsage: true, StatusCode: 200,
			PromptTokens: 2218, CachedTokens: 0, CompletionTokens: 92,
		})
	}
	require.True(t, blocked, "a padded shared-proxy pipeline must still be enforced")
}

// The scan is unchanged; only Finalize now folds in the hash it used to drop.
func BenchmarkSkeletonOversizeFinalize(b *testing.B) {
	text := []byte(strings.Repeat("You translate release notes into terse bullet points. ", 400))
	b.ReportAllocs()
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		sb := &SkeletonBuilder{}
		_, _ = sb.Write(text)
		_, _, _, _, _, _ = sb.Finalize()
	}
}
