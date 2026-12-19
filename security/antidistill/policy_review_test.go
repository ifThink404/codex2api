package antidistill

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSingleTurnOptionsDoNotLockAnotherRequest(t *testing.T) {
	for _, kind := range []string{"sample", "probabilities"} {
		e := NewEngine(reviewConfig())
		for i := range 10 {
			r := reviewTurn(i)
			r.GatewayUserID = 135
			if i == 8 {
				if kind == "sample" {
					r.SampleN = 2
				} else {
					r.Logprobs, r.TopLogprobs = true, 5
				}
			}
			d := reviewDeliver(e, r, reviewUsage())
			require.Equal(t, i == 8, d.Blocked, kind)
			require.Empty(t, d.QuarantineScope)
		}
	}
}

func TestGroupThresholdIsIndependentFromRequestOptions(t *testing.T) {
	for _, kind := range []string{"ua", "template"} {
		c := reviewConfig()
		n := 24
		o := reviewUsage()
		o.CompletionTokens = 1150
		sig := uaStatelessProfileSignal
		if kind == "template" {
			n = 12
			sig = templateCoTSignal
			o.CompletionTokens = 2600
			o.ReasoningTokens = 1600
		}
		c.BaseRules[signalNames[sig]] = BaseRule{Mode: RuleQuarantine, Weight: 35}
		e := NewEngine(c)
		for i := 0; i < n+2; i++ {
			r := reviewTurn(i)
			r.UserAgent = "Readership/1"
			if kind == "ua" {
				r.SystemPromptHash = ""
				r.SystemSkeletonHash = [16]byte{}
				r.SystemStableBytes = 0
			}
			if i == n {
				r.SampleN = 2
			}
			d := reviewDeliver(e, r, o)
			require.Equal(t, i == n, d.Blocked)
			if i == n {
				require.Equal(t, 80, d.Score)
				require.Less(t, int(d.ScoreExplanation.QuarantineScore), c.BlockThreshold)
			}
			require.Empty(t, d.QuarantineScope)
		}
	}
}

func TestProfileDoesNotTransferAcrossModelOrProtocol(t *testing.T) {
	for _, scope := range []string{"template", "stateless"} {
		for _, warm := range []bool{false, true} {
			if warm && scope == "template" {
				continue
			} // Templates intentionally are not persisted.
			c := reviewConfig()
			e := NewEngine(c)
			n := 24
			o := reviewUsage()
			o.CompletionTokens = 1150
			if scope == "template" {
				n = 12
				o.CompletionTokens = 2600
				o.ReasoningTokens = 1600
			}
			for i := 0; i <= n; i++ {
				in := reviewTurn(i)
				in.UserAgent = "Client"
				d := reviewDeliver(e, in, o)
				if i < n {
					require.False(t, d.Blocked)
				} else {
					require.Equal(t, scope, d.QuarantineScope)
				}
			}
			if warm {
				now := testTime.Add(25 * time.Second)
				im := e.SnapshotWarm(now)
				e = NewEngine(c)
				counts, quality := e.RestoreWarm(im, now, true)
				require.Equal(t, "warm", quality)
				require.Positive(t, counts.Quarantines)
			}
			for i := range 3 {
				in := reviewTurn(27 + i)
				in.UserAgent = "Client"
				if i == 0 {
					in.Model = "another-model"
				}
				if i == 1 {
					in.Endpoint = "/v1/messages"
				}
				d := reviewDeliver(e, in, o)
				require.Equal(t, i == 2, d.Blocked, scope)
				if i == 2 {
					require.True(t, d.Quarantined)
					require.Equal(t, scope, d.QuarantineScope)
					require.NotEmpty(t, d.OriginDecisionID)
				}
			}
		}
	}
}

func TestWeakGroupCannotHideAnotherRule(t *testing.T) {
	for _, mode := range []string{RuleOff, RuleObserve, RuleAssist, RuleRequest, RuleQuarantine} {
		cfg := reviewConfig()
		cfg.BaseRules[signalNames[uaStatelessProfileSignal]] = BaseRule{mode, 1}
		e := NewEngine(cfg)
		o := reviewUsage()
		o.CompletionTokens = 1150
		for i := range 26 {
			r := reviewTurn(i)
			r.UserAgent = "Readership/1"
			d := reviewDeliver(e, r, o)
			if i < 24 {
				require.False(t, d.Blocked)
				continue
			}
			require.Equal(t, "pipeline", d.QuarantineScope, mode)
			require.EqualValues(t, 75, d.ScoreExplanation.QuarantineScore)
			if i == 25 {
				require.True(t, d.Quarantined)
				require.NotContains(t, d.Signals, signalNames[uaStatelessProfileSignal])
			}
		}
	}
}

func TestOverlappingGroupsAreNotAdditiveAtHigherThreshold(t *testing.T) {
	c := reviewConfig()
	c.BlockThreshold = 80
	e := NewEngine(c)
	o := reviewUsage()
	o.CompletionTokens, o.ReasoningTokens = 2600, 1600
	var seen bool
	for i := range 60 {
		in := reviewTurn(i)
		in.UserAgent = "Shared-Reader"
		d := reviewDeliver(e, in, o)
		require.False(t, d.Blocked, "same deliveries cannot vote several times")
		if i >= 24 && !d.RepeatedObservation {
			require.Contains(t, d.Signals, signalNames[uaStatelessProfileSignal])
			require.Contains(t, d.Signals, signalNames[templateCoTSignal])
			require.Contains(t, d.Signals, signalNames[virtualPipelineSignal])
			require.EqualValues(t, 75, d.ScoreExplanation.EnforcementScore)
			require.EqualValues(t, 75, d.ScoreExplanation.QuarantineScore)
			seen = true
		}
	}
	require.True(t, seen)
}

func TestPerKeyProfileChangesPreserveUnrelatedHolds(t *testing.T) {
	c := reviewConfig()
	e := NewEngine(c)
	input := func(id int64) RequestInput {
		r := reviewTurn(0)
		r.APIKeyID = id
		r.ReasoningEffort = "high"
		r.PromptText = strings.Repeat(fmt.Sprintf("请检查第%d份通知的时间和场馆。", id), 8)
		r.PromptBytes = len(r.PromptText)
		return r
	}
	for _, id := range []int64{23, 24} {
		require.Equal(t, "prompt", triggerRollout(t, e, input(id)).QuarantineScope)
	}
	before := e.StatsSnapshot(testTime)
	require.Len(t, before.ActivePromptQuarantines, 2)
	require.Len(t, before.ActiveKeyPromptQuarantines, 2)
	c.BehaviorMonitorKeyIDs = []string{"24"}
	e.UpdateConfig(c)
	after := e.StatsSnapshot(testTime)
	require.Len(t, after.ActivePromptQuarantines, 1)
	require.Len(t, after.ActiveKeyPromptQuarantines, 1)
	require.True(t, e.Evaluate(input(23)).Quarantined)
	require.False(t, e.Evaluate(input(24)).Quarantined)
}

func TestReviewKeepsEnforcementAndRechecksSparseOrSharedEvidence(t *testing.T) {
	for _, mode := range []string{ModeBlock, ModeMonitor} {
		for _, tc := range []struct{ name, want string }{
			{"common", "metadata_only"}, {"sparse", "sparse_cache"}, {"outlier", "isolated_output"},
			{"multiple", "short_history"}, {"ua", "shared_source"}, {"batch", "supported"}, {"strong", "supported"},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				c := reviewConfig()
				c.Mode = mode
				e := NewEngine(c)
				var first Decision
				for i := range 36 {
					r := reviewTurn(i)
					o := reviewUsage()
					switch tc.name {
					case "sparse":
						o.CacheReadUnknown = i%24 >= 5
					case "outlier":
						r.GatewayUserID = 71
						// Isolate the one-off output from the unrelated shared-template path.
						r.SystemPromptHash = ""
						r.SystemSkeletonHash = [16]byte{}
						r.SystemStableBytes = 0
						if i == 1 {
							o.CompletionTokens = 20800
						}
					case "multiple":
						r.CollapsedHistory = true
					case "ua":
						r.UserAgent = "Readership/1"
						r.SystemPromptHash = ""
						r.SystemSkeletonHash = [16]byte{}
						r.SystemStableBytes = 0
						o.CompletionTokens = 1150
					case "strong":
						r.GatewayUserID = 75
						o.CompletionTokens = 2800
						o.ReasoningTokens = 900
					case "batch":
						r.Stream = false
						o.PromptTokens, o.CompletionTokens = 2800, 58
					}
					d := reviewDeliver(e, r, o)
					if !d.Flagged || d.ObservationOnly {
						continue
					}
					if first.DecisionID == "" {
						first = d
					}
					require.Equal(t, mode == ModeBlock, d.Blocked)
					require.Equal(t, tc.want, d.PreviewReason)
					if d.Quarantined {
						require.Equal(t, first.DecisionID, d.OriginDecisionID)
					}
				}
				require.NotEmpty(t, first.DecisionID)
				if tc.name == "common" || tc.name == "batch" {
					require.NotNil(t, first.ScoreExplanation.PipelineScoreDetail, "monitor needs the same evidence breakdown")
				}
				s := e.StatsSnapshot(testTime.Add(38 * time.Second))
				require.Positive(t, s.PolicyReview.Evaluated)
				require.Equal(t, s.PolicyReview.Evaluated, s.PolicyReview.ByReason[tc.want])
				require.Equal(t, s.TotalInherited, s.PolicyReview.Inherited)
				if tc.want == "supported" {
					require.Zero(t, s.PolicyReview.Reconsider)
				} else {
					require.Equal(t, s.PolicyReview.Evaluated, s.PolicyReview.Reconsider)
				}
				if mode == ModeMonitor {
					require.Zero(t, s.TotalBlocked)
					require.Zero(t, s.RetainedBlockedActors)
				}
				c.BlockThreshold++
				e.UpdateConfig(c)
				require.Zero(t, e.StatsSnapshot(testTime).PolicyReview.Evaluated)
			})
		}
	}
}

func TestMonitorPipelineDeduplicatesOnlyUnchangedDetails(t *testing.T) {
	c := reviewConfig()
	c.Mode = ModeMonitor
	e := NewEngine(c)
	detailed, repeated := 0, 0
	for i := range 42 {
		in := reviewTurn(i)
		in.UserAgent = "Stable/1"
		in.ClientIP = "203.0.113.15"
		if i >= 37 {
			in.Now = in.Now.Add(time.Minute)
		}
		d := reviewDeliver(e, in, reviewUsage())
		require.False(t, d.Blocked)
		if !d.PipelineReady {
			continue
		}
		require.Equal(t, "metadata_only", d.PreviewReason)
		if d.RepeatedObservation {
			repeated++
			require.Nil(t, d.ScoreExplanation)
			continue
		}
		require.NotNil(t, d.ScoreExplanation.PipelineScoreDetail)
		detailed++
	}
	require.GreaterOrEqual(t, detailed, 3, "first, burst change and minute rollover")
	require.Positive(t, repeated)
	s := e.StatsSnapshot(testTime.Add(105 * time.Second))
	require.EqualValues(t, 18, s.PolicyReview.Evaluated)
	require.EqualValues(t, 18, s.PolicyReview.Reconsider)
	require.GreaterOrEqual(t, s.TotalRepeatedObservations, int64(repeated))
}

func TestConcurrentGroupDecisionsHaveOneOrigin(t *testing.T) {
	for _, kind := range []string{"ua", "template", "pipeline"} {
		t.Run(kind, func(t *testing.T) {
			c := reviewConfig()
			e := NewEngine(c)
			o := reviewUsage()
			n := 24
			if kind == "template" {
				o.CompletionTokens = 2600
				o.ReasoningTokens = 1550
				n = 12
			}
			if kind == "ua" {
				o.CompletionTokens = 1100
			}
			input := func(i int) RequestInput {
				in := reviewTurn(i)
				if kind == "ua" {
					in.UserAgent = "client"
				}
				return in
			}
			for i := range n {
				require.False(t, reviewDeliver(e, input(i), o).Blocked)
			}
			const workers = 64
			start := make(chan struct{})
			decisions := make(chan Decision, workers)
			for i := range workers {
				go func() {
					in := input(i + 50)
					in.Now = testTime.Add(40 * time.Second)
					<-start
					decisions <- reviewDeliver(e, in, o)
				}()
			}
			close(start)
			ids := map[string]struct{}{}
			for range workers {
				d := <-decisions
				require.True(t, d.Blocked)
				if d.Quarantined {
					require.NotEmpty(t, d.OriginDecisionID)
					ids[d.OriginDecisionID] = struct{}{}
				} else {
					ids[d.DecisionID] = struct{}{}
				}
			}
			require.Len(t, ids, 1)
			s := e.StatsSnapshot(testTime.Add(41 * time.Second))
			require.EqualValues(t, workers, s.TotalBlocked)
			require.EqualValues(t, workers-1, s.TotalInherited)
			require.EqualValues(t, workers, s.PolicyReview.Evaluated)
		})
	}
}

func TestReviewKeepsCorroboratedDistributedBatchSeparateFromOtherTemplates(t *testing.T) {
	for _, stream := range []bool{false, true} {
		c := reviewConfig()
		e := NewEngine(c)
		n := 24
		if stream {
			n = 12
		}
		for i := range n + 2 {
			r := reviewTurn(i)
			r.UserAgent = "App"
			r.Stream = stream
			r.SystemStableBytes = 2500
			r.SystemPromptBytes = 2500
			o := reviewUsage()
			o.CompletionTokens, o.ReasoningTokens = 2300, 900
			if stream {
				o.CompletionTokens, o.ReasoningTokens = 3000, 1850
				r.ReasoningEffort = "high"
			}
			d := reviewDeliver(e, r, o)
			if i < n {
				require.False(t, d.Blocked)
				continue
			}
			require.True(t, d.Blocked)
			require.Equal(t, "supported", d.PreviewReason)
		}
		r := reviewTurn(n + 4)
		r.UserAgent = "App"
		r.SystemPromptHash = "independent"
		r.SystemSkeletonHash = [16]byte{79}
		d := reviewDeliver(e, r, reviewUsage())
		if stream {
			require.False(t, d.Blocked)
		} else {
			// The currently enforced UA rule still fires. Template support cannot
			// be copied to another application in the candidate review.
			require.True(t, d.Quarantined)
			require.Equal(t, "shared_source", d.PreviewReason)
		}
	}
}

func TestReviewSnapshotsAndReturnedResultsAreIsolated(t *testing.T) {
	c := reviewConfig()
	e := NewEngine(c)
	var original PipelineScoreDetail
	for i := range 32 {
		r := reviewTurn(i)
		d := reviewDeliver(e, r, reviewUsage())
		if i < 24 {
			continue
		}
		require.NotNil(t, d.ScoreExplanation)
		info := d.ScoreExplanation.PipelineScoreDetail
		require.NotNil(t, info)
		if i == 24 {
			original = *info
		} else {
			require.Equal(t, original, *info)
		}
		info.Score = -1
		info.Traits[0].Observed = -100
		d.ScoreExplanation.Source = "mutated"
		s := e.StatsSnapshot(r.Now)
		for _, event := range s.RecentEvents {
			require.NotEqual(t, "mutated", event.ScoreExplanation.Source)
			require.Equal(t, original, *event.ScoreExplanation.PipelineScoreDetail)
			event.ScoreExplanation.PipelineScoreDetail.Traits[0].Observed = -2
		}
		for _, a := range s.TopFlaggedActors {
			require.Equal(t, original, *a.ScoreExplanation.PipelineScoreDetail)
			a.ScoreExplanation.PipelineScoreDetail.Score = -3
		}
	}
}

func TestRecheckProfileWhenTaskBecomesInteractive(t *testing.T) {
	e := NewEngine(reviewConfig())
	for i := range 12 {
		r := reviewTurn(i)
		r.GatewayUserID = 103
		o := reviewUsage()
		o.CompletionTokens = 2850
		switch i {
		case 9:
			r.HasSessionAnchor = true
			r.SessionID = "confirmed"
		case 10:
			r.HasAttachments = true
		case 11:
			r.HasToolOutputs = true
			r.HasTools = true
		}
		d := reviewDeliver(e, r, o)
		require.Equal(t, i == 8, d.Blocked, "i=%d", i)
	}
}
