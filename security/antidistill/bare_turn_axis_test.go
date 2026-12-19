package antidistill

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Sending no instructions used to remove the only axis a bare turn could be
// grouped by, so the cheapest way past the pipeline layer was to say nothing.
func TestBareTurnWithoutSystemPromptStillFormsAxis(t *testing.T) {
	for _, bytes := range []uint32{0, 91, 255} {
		t.Run(fmt.Sprintf("system_bytes=%d", bytes), func(t *testing.T) {
			in := requestFor("Go-http-client/2.0", "172.17.0.1", "summarise this")
			in.APIKeyID = 7
			in.SystemStableBytes = bytes
			in.Now = testTime
			p := &preparedRequest{}
			p.bareStateless = true
			p.populateVirtualPipelines(in)
			require.NotZero(t, p.vpCount, "a bare turn must belong to some cohort")
			require.Equal(t, axisBareTurn, p.vpKeys[0].kind)
		})
	}
}

// A turn that does state instructions keeps its own skeleton axis and must not
// be swept into the bare cohort.
func TestStatedInstructionsKeepTheirOwnAxis(t *testing.T) {
	in := requestFor("Codex Desktop/0.171.0", "172.17.0.1", "continue the refactor")
	in.APIKeyID = 7
	in.SystemSkeletonHash = [16]byte{'r', 'e', 'a', 'l', 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2}
	in.SystemStableBytes = 2600
	in.Now = testTime
	p := &preparedRequest{}
	p.bareStateless = true
	p.populateVirtualPipelines(in)
	require.Equal(t, axisSystemSkeleton, p.vpKeys[0].kind)
	for i := uint8(0); i < p.vpCount; i++ {
		require.NotEqual(t, axisBareTurn, p.vpKeys[i].kind, "a stated prompt is not a bare turn")
	}
}

// The bare cohort is deliberately coarse: it groups every turn on a model and
// endpoint that states no instructions, so quarantining it would block whoever
// else is doing the same. It exists to end the invisibility, not to act, and
// must stay observational however strong its numbers look.
func TestBareTurnCohortNeverSelfEnforces(t *testing.T) {
	cfg := compileConfig(scoringConfig())
	st := &virtualPipelineState{}
	st.key = pipelineKey{context: 11, kind: axisBareTurn, id: bareTurnAxisID}
	st.metaBytes, st.metaTokens = 4096, 128 // far past what Axis A would need
	for i := range 30 {
		o := pipelineOutcome{
			middleHash: uint64(i + 1), // distinct prompts: required by the strict gate
			prompt:     3200, cached: 0, completion: 2400, reasoning: 900,
			flags: makePipelineFlags(bucketEligible, false, false, true, false, false,
				false, false, true, false, false),
		}
		st.push(o, testTime.Add(time.Duration(i)*time.Second).UnixNano(), cfg)
	}
	ev := st.evaluate(testTime.Add(31*time.Second).UnixNano(), cfg)
	require.False(t, ev.enforceOK, "a bare cohort must never quarantine on its own")

	// It must also be unable to reach enforcement by joining a composite.
	p := &preparedRequest{}
	p.bareStateless = true
	in := requestFor("Go-http-client/2.0", "172.17.0.1", "harvest")
	in.APIKeyID = 7
	in.SystemStableBytes = 0
	in.Now = testTime
	p.cacheKeyOnly, p.cacheKeyHash = true, 0x1234
	p.populateVirtualPipelines(in)
	require.Zero(t, p.vpCompositeAxes&(1<<axisBareTurn), "the bare marker is not an identity a composite can count")
}

// addAxis drops silently when the slot array is full, so a weak axis taking a
// slot costs whichever axis registers last — which is the composite, the only
// one that enforces on two independent identities. A request that can form
// every axis must still form them all.
func TestWeakAxesNeverDisplaceAnEnforcingOne(t *testing.T) {
	in := requestFor("Go-http-client/1.1", "172.17.0.1", "harvest this")
	in.APIKeyID = 7
	in.Now = testTime
	// Axis A, B and C all present, and a system prompt under the floor would
	// also admit the bare cohort if it were allowed to take a slot first.
	in.SystemSkeletonHash = [16]byte{'s', 'y', 's', 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3}
	in.SystemStableBytes, in.SystemStableTokens = 2600, 90
	in.UserWrapperHash = [16]byte{'w', 'r', 'p', 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 9, 8, 7}
	in.UserWrapperEligible, in.UserWrapperFamilyCount = true, 2
	in.UserWrapperPrefixHash = [16]byte{'p', 'f', 'x', 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
	in.ResponseFormatKind = ResponseFormatCustomSchema
	in.ResponseFormatHash = [16]byte{'s', 'c', 'h', 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2}

	p := &preparedRequest{}
	p.bareStateless = true
	p.cacheKeyOnly, p.cacheKeyHash = true, 0xabcd
	p.populateVirtualPipelines(in)

	formed := map[pipelineAxis]bool{}
	for i := uint8(0); i < p.vpCount; i++ {
		formed[p.vpKeys[i].kind] = true
	}
	for _, kind := range []pipelineAxis{axisSystemSkeleton, axisUserWrapper, axisResponseSchema, axisStaticCacheKey, axisComposite} {
		require.True(t, formed[kind], "%s must never be crowded out of the slots", kind)
	}
	// The invariant that protects this: a slot for every axis that can be
	// registered. Sizing to the number that happened to exist means the next
	// axis added silently costs whichever one registers last, which is how
	// the composite was lost once already.
	require.GreaterOrEqual(t, len(p.vpKeys), int(axisCount)-1,
		"every registerable axis needs a slot, or addAxis drops one without saying so")
}
