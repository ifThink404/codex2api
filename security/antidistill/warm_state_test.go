package antidistill

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func recoveryConfig() Config {
	c := DefaultConfig()
	c.Enabled = true
	c.Mode = ModeBlock
	c.VirtualPipelineMode = VirtualPipelineModeEnforce
	return c
}

// All fixtures describe already-delivered observations, not network requests.
func recoveryFixture(t *testing.T, e *Engine, now time.Time) WarmImage {
	t.Helper()
	image := e.SnapshotWarm(now)
	q := WarmQ{Until: now.Add(45 * time.Second).UnixNano(), Score: 75, Signals: uint32(1 << uaStatelessProfileSignal), Hits: 3}
	ua := WarmGroup{Key: 1, UA: hashString("recovery-fixture"), Q: &q}
	pipe := WarmGroup{Key: 1, Axis: uint8(axisSystemSkeleton), ID: [16]byte{1, 2, 3}, Context: 4242, Model: "fixture", Endpoint: "/v1/responses", MetaBytes: 4096, MetaTokens: 140}
	pipe.Q = &WarmQ{Until: now.Add(45 * time.Second).UnixNano(), Score: 75, Signals: uint32(1 << virtualPipelineSignal), Hits: 2}
	for i := 1; i <= 25; i++ {
		ts := now.Add(time.Duration(i-26) * time.Second).UnixNano()
		ua.Points = append(ua.Points, WarmPoint{At: ts, In: 2200, Out: 2400, Reason: 900, Flags: 2, Digest: promptDigest{byte(i)}})
		pipe.Points = append(pipe.Points, WarmPoint{At: ts, In: 2200, Out: 2400, Reason: 900, Flags: makePipelineFlags(bucketEligible, false, true, false, false, false, false, false, false, false, true), Middle: uint64(i)})
	}
	image.Shards[1].Groups = []WarmGroup{ua, pipe}
	return image
}
func warmByKind(e *Engine, now time.Time) (ua, pipe WarmGroup) {
	for _, g := range e.SnapshotWarm(now).Shards[1].Groups {
		if g.UA != 0 {
			ua = g
		} else {
			pipe = g
		}
	}
	return
}
func TestWarmProjectionRoundTrip(t *testing.T) {
	now := time.Now().UTC()
	e := NewEngine(recoveryConfig())
	initial := recoveryFixture(t, e, now)
	stats, quality := e.RestoreWarm(initial, now, true)
	require.Equal(t, "warm", quality)
	require.Equal(t, 1, stats.UA)
	require.Equal(t, 1, stats.Pipelines)
	ua, pipe := warmByKind(e, now)
	require.Len(t, ua.Points, 25)
	require.Len(t, pipe.Points, 25)
	require.NotNil(t, pipe.Q)
	require.Equal(t, initial.Shards[1].Groups[1].Q.Until, pipe.Q.Until)
	require.NotNil(t, ua.Q)
	require.Equal(t, initial.Shards[1].Groups[0].Q.Until, ua.Q.Until)
	encoded, err := json.Marshal(e.SnapshotWarm(now))
	require.NoError(t, err)
	var saved WarmImage
	require.NoError(t, json.Unmarshal(encoded, &saved))
	restarted := NewEngine(recoveryConfig())
	restarted.RestoreWarm(saved, now.Add(time.Second), true)
	a, p := warmByKind(restarted, now.Add(time.Second))
	require.Equal(t, ua.Points, a.Points)
	require.Equal(t, pipe.Points, p.Points)
	require.Equal(t, ua.Q.Until, a.Q.Until)
	require.NotNil(t, p.Q)
	require.Equal(t, pipe.Q.Until, p.Q.Until)
	// Both token and negative/unknown cache semantics survive restoration.
	local := NewEngine(recoveryConfig())
	got := local.SnapshotWarm(now)
	positive := initial.Shards[1].Groups[0]
	positive.Q = nil
	positive.Points = []WarmPoint{{At: now.UnixNano(), In: 3000, Cached: 1000, Out: 4, Digest: promptDigest{99}}}
	veto := initial.Shards[1].Groups[1]
	veto.Points = []WarmPoint{{At: now.UnixNano(), Flags: uint16(bucketEligible) | poVetoed | poCacheUnknown | poSession, In: 3000, Out: 5, Middle: 99}}
	got.Shards[1].Groups = []WarmGroup{positive, veto}
	local.RestoreWarm(got, now, true)
	local.RestoreWarm(saved, now, true)
	a, p = warmByKind(local, now)
	require.Nil(t, a.Q)
	require.Len(t, p.Points, 26)
	last := p.Points[len(p.Points)-1]
	require.NotZero(t, last.Flags&poVetoed)
	require.NotZero(t, last.Flags&poCacheUnknown)
	require.NotZero(t, last.Flags&poSession)
	// Single code-fence vetoed turn (1/26 = 3.8% < 25%) must NOT revoke quarantine (B4).
	require.NotNil(t, p.Q)
}
func TestWarmCompatibilityExpiryAndProof(t *testing.T) {
	now := time.Now()
	e := NewEngine(recoveryConfig())
	saved := recoveryFixture(t, e, now)
	digest := promptDigest{9}
	actor := "historical-private-actor"
	saved.Shards[1].Proofs = []WarmProof{{Key: 1, Context: 22, Cache: 33, Digest: digest, Until: now.Add(time.Minute).UnixNano(), Actor: warmActor(actor)}, {Key: 1, Context: 44, Cache: 55, Digest: digest, Until: now.Add(time.Minute).UnixNano()}}
	legacy := NewLegacyEvidenceEngine(recoveryConfig())
	c, quality := legacy.RestoreWarm(saved, now, true)
	require.Equal(t, "partial", quality)
	require.Equal(t, 1, c.UA)
	require.Zero(t, c.Pipelines)
	require.True(t, legacy.hasRecoveredProof(actor, 22, 33, digest, now.UnixNano()))
	require.True(t, legacy.keys[1].hasCacheProof(1, 44, 55, digest, now.UnixNano()))
	wire, err := json.Marshal(legacy.SnapshotWarm(now))
	require.NoError(t, err)
	require.NotContains(t, string(wire), actor)
	empty := NewEngine(recoveryConfig())
	s, _ := empty.RestoreWarm(saved, now.Add(15*time.Minute), true)
	require.Zero(t, s.UA)
	require.Zero(t, s.Quarantines)
	require.Zero(t, s.Pipelines)
	require.Zero(t, s.Proofs)
	strict := recoveryConfig()
	strict.SharedProxyCIDRs = []string{"192.0.2.0/24"}
	_, quality = NewEngine(strict).RestoreWarm(saved, now, true)
	require.Equal(t, "incompatible", quality)
	local := NewEngine(recoveryConfig())
	local.RestoreWarm(saved, now, false)
	a, _ := warmByKind(local, now)
	require.Nil(t, a.Q)
	local.Reset()
	require.False(t, local.hasRecoveredProof(actor, 22, 33, digest, now.UnixNano()))
}
func TestWarmShadowComparedWithoutMutatingDecision(t *testing.T) {
	now := time.Now()
	live := NewEngine(recoveryConfig())
	shadow := live.NewWarmShadow()
	saved := recoveryFixture(t, shadow, now)
	shadow.RestoreWarm(saved, now, true)
	live.SetWarmShadow(shadow)
	live.TrackWarmTurns()
	in := RequestInput{APIKeyID: 1, Model: "fixture", Endpoint: "/v1/responses", ClientIP: "192.0.2.2", UserAgent: "recovery-fixture", MessageCount: 1, PromptText: strings.Repeat("ordinary text ", 25), Now: now}
	d, h := live.BeginTurn(in)
	require.False(t, d.Blocked)
	n, delta := live.WarmComparison()
	require.EqualValues(t, 1, n)
	require.EqualValues(t, 1, delta)
	require.EqualValues(t, 1, live.WarmOutstanding())
	live.FinishTurn(h, TurnOutcome{Now: now, Delivered: true, HasUsage: true, PromptTokens: 3000, CachedTokens: 2000, CompletionTokens: 10})
	live.FinishTurn(h, TurnOutcome{Now: now})
	require.Zero(t, live.WarmOutstanding())
	live.ReleaseQuarantines()
	snap := shadow.StatsSnapshot(now)
	require.Empty(t, snap.ActiveStatelessQuarantines)
}

func TestWarmLocalControlCannotBeUndoneBySlowRestore(t *testing.T) {
	now := time.Now()
	e := NewEngine(recoveryConfig())
	snap := recoveryFixture(t, e, now)
	previous := e.WarmControlChange()
	e.Reset()
	count, quality := e.RestoreWarmAtControl(snap, now, true, previous)
	require.Equal(t, "generation_changed", quality)
	require.Zero(t, count)
	require.False(t, e.AttachWarmShadowAtControl(e.NewWarmShadow(), previous))
	require.Empty(t, e.SnapshotWarm(now).Shards[1].Groups)
}

func TestWarmBudgetOmitsCompleteKeysWithoutRestoringRisk(t *testing.T) {
	e := NewEngine(recoveryConfig())
	cfg := e.cfg.Load()
	now := time.Now()
	s := &e.keys[1]
	s.mu.Lock()
	for _, id := range []int64{1, 17, 33} {
		k := s.ensureKeyLocked(id, now.UnixNano())
		k.uaProfiles = make(map[uint64]*keyUAProfileState)
		for i := uint64(1); i <= 64; i++ {
			u := &keyUAProfileState{uaHash: i}
			u.element = k.uaProfileLRU.PushFront(u)
			k.uaProfiles[i] = u
			for n := uint64(1); n <= 64; n++ {
				u.push(keyUAProfileOutcome{at: now.UnixNano(), prompt: 1500, completion: 30, digest: promptDigest{byte(n)}}, cfg)
			}
		}
	}
	s.mu.Unlock()
	image := e.SnapshotWarm(now)
	require.Equal(t, []int64{1}, image.Shards[1].Omitted)
	require.Len(t, image.Shards[1].Groups, 128)
	for _, group := range image.Shards[1].Groups {
		require.NotEqual(t, int64(1), group.Key)
	}
	clean := NewEngine(recoveryConfig())
	counts, quality := clean.RestoreWarm(image, now, false)
	require.Equal(t, "partial", quality)
	require.Equal(t, 1, counts.OmittedKeys)
	require.Equal(t, 128, counts.UA)
}
