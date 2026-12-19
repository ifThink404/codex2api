package proxy

import (
	"context"
	"fmt"
	"github.com/stretchr/testify/assert"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/antidistill"
	"github.com/stretchr/testify/require"
)

func testRecoveryDB(t *testing.T) *database.DB {
	t.Helper()
	d, err := database.New("sqlite", filepath.Join(t.TempDir(), "recovery.db"))
	require.NoError(t, err)
	t.Cleanup(func() { d.Close() })
	return d
}
func newTestRecovery(d *database.DB, mode string) *AntiDistillationRecovery {
	cfg := antidistill.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = antidistill.ModeBlock
	cfg.VirtualPipelineMode = antidistill.VirtualPipelineModeEnforce
	r := newEngineRecovery(d, "recover-fixture", antidistill.NewEngine(cfg))
	_ = r.SetMode(mode)
	return r
}
func observation(n int) antidistill.RequestInput {
	return antidistill.RequestInput{APIKeyID: 1, Model: "fixture", Endpoint: "/v1/responses", ClientIP: "192.0.2.3", UserAgent: "neutral-fixture", PromptText: fmt.Sprintf("Review example %d for a local recovery test.", n), MessageCount: 1, Now: time.Now()}
}
func finishTestTurn(e *antidistill.Engine, h antidistill.TurnHandle) {
	e.FinishTurn(h, antidistill.TurnOutcome{Now: time.Now(), Delivered: true, HasUsage: true, PromptTokens: 1500, CompletionTokens: 20, CachedTokens: 500})
}
func countWarmUA(e *antidistill.Engine) int {
	n := 0
	for _, s := range e.SnapshotWarm(time.Now()).Shards {
		for _, g := range s.Groups {
			if g.UA != 0 {
				n += len(g.Points)
			}
		}
	}
	return n
}
func TestWarmBlueGreenTailIncludedExactlyOnce(t *testing.T) {
	d := testRecoveryDB(t)
	old := newTestRecovery(d, "enforce")
	next := newTestRecovery(d, "enforce")
	ctx := t.Context()
	require.NoError(t, old.Startup(ctx, true))
	_, h := old.engine.BeginTurn(observation(1))
	finishTestTurn(old.engine, h)
	require.NoError(t, old.BeginHandoff(ctx))
	require.NoError(t, next.Startup(ctx, true))
	require.Equal(t, "prepared", next.Status().Phase)
	require.Equal(t, 0, countWarmUA(next.engine), "preload must not affect serving")
	_, oldFlight := old.engine.BeginTurn(observation(2))
	_, newFlight := next.engine.BeginTurn(observation(3))
	_, done := next.engine.BeginTurn(observation(4))
	finishTestTurn(next.engine, done)
	require.ErrorIs(t, old.Seal(ctx), ErrAntiDistillationDraining)
	require.ErrorIs(t, next.Promote(ctx), database.ErrRecoveryHandoff)
	finishTestTurn(old.engine, oldFlight)
	require.NoError(t, old.Flush(ctx))
	require.NoError(t, next.Prepare(ctx))
	require.NoError(t, old.Seal(ctx))
	require.NoError(t, old.Seal(ctx))
	require.NoError(t, next.Promote(ctx))
	require.Equal(t, 3, countWarmUA(next.engine))
	finishTestTurn(next.engine, newFlight)
	finishTestTurn(next.engine, newFlight)
	require.NoError(t, next.Promote(ctx))
	require.Equal(t, 4, countWarmUA(next.engine))
	require.NoError(t, next.Seal(ctx))
	restart := newTestRecovery(d, "enforce")
	require.NoError(t, restart.Startup(ctx, true))
	require.Equal(t, 4, countWarmUA(restart.engine))
	require.Equal(t, "warm", restart.Status().Quality)
}
func TestWarmShadowAndPersistentReset(t *testing.T) {
	d := testRecoveryDB(t)
	old := newTestRecovery(d, "enforce")
	ctx := t.Context()
	require.NoError(t, old.Activate(ctx))
	_, h := old.engine.BeginTurn(observation(1))
	finishTestTurn(old.engine, h)
	require.NoError(t, old.Seal(ctx))
	next := newTestRecovery(d, "shadow")
	require.NoError(t, next.Activate(ctx))
	require.Zero(t, countWarmUA(next.engine))
	require.Equal(t, 1, countWarmUA(next.preview))
	_, h = next.engine.BeginTurn(observation(2))
	finishTestTurn(next.engine, h)
	require.EqualValues(t, 1, next.Status().ShadowCompared)
	gen, err := d.AdvanceAntiDistillationGeneration(ctx, "recover-fixture", false)
	require.NoError(t, err)
	next.engine.Reset()
	require.NoError(t, next.GenerationApplied(ctx, gen))
	require.Nil(t, next.preview)
	require.NoError(t, next.Seal(ctx))
	r := newTestRecovery(d, "enforce")
	require.NoError(t, r.Activate(ctx))
	require.Zero(t, countWarmUA(r.engine))
}

func TestWarmAlgorithmSwitchAcrossCleanHandoff(t *testing.T) {
	d := testRecoveryDB(t)
	ctx := t.Context()
	old := newTestRecovery(d, "shadow")
	old.engine = antidistill.NewLegacyEvidenceEngine(old.engine.Config())
	require.NoError(t, old.Activate(ctx))
	in := observation(1)
	_, h := old.engine.BeginTurn(in)
	finishTestTurn(old.engine, h)
	before := old.engine.SnapshotWarm(time.Now())
	require.NotEmpty(t, before.Shards[1].Groups)
	// Populate a historical legacy-only pipeline directly from a typed numeric
	// fixture; this exercises scope compatibility without synthetic traffic.
	prior := old.engine.NewWarmShadow().SnapshotWarm(time.Now())
	prior.Shards[1].Groups = []antidistill.WarmGroup{{Key: 1, Axis: 1, Context: 7, ID: [16]byte{3}, Model: "fixture",
		Endpoint: "/v1/responses", Points: []antidistill.WarmPoint{{At: time.Now().UnixNano(), In: 2200, Out: 2, Flags: 2}}}}
	_, quality := old.engine.RestoreWarm(prior, time.Now(), true)
	require.Equal(t, "warm", quality)
	require.NoError(t, old.BeginHandoff(ctx))
	next := newTestRecovery(d, "enforce")
	require.NoError(t, next.Prepare(ctx))
	require.Equal(t, "partial", next.Status().Quality)
	require.NoError(t, old.Seal(ctx))
	require.NoError(t, next.Promote(ctx))
	require.Equal(t, "partial", next.Status().Quality)
	require.Equal(t, before.Shards[1].Groups[0].UA, next.engine.SnapshotWarm(time.Now()).Shards[1].Groups[0].UA)
	require.Zero(t, next.Status().RestoredPipelines)
	require.Zero(t, next.Status().RestoredQuarantines)
}
func TestWarmReleaseDuringTransferAndRestart(t *testing.T) {
	d := testRecoveryDB(t)
	ctx := t.Context()
	a := newTestRecovery(d, "enforce")
	b := newTestRecovery(d, "enforce")
	require.NoError(t, a.Activate(ctx))
	_, h := a.engine.BeginTurn(observation(1))
	finishTestTurn(a.engine, h)
	raw := a.engine.SnapshotWarm(time.Now())
	when := time.Now().Add(time.Minute).UnixNano()
	raw.Shards[1].Groups[0].Points[0].Cached = 0
	raw.Shards[1].Groups[0].Q = &antidistill.WarmQ{Until: when, Score: 75}
	a.engine.Reset()
	a.engine.RestoreWarm(raw, time.Now(), true)
	require.NoError(t, a.BeginHandoff(ctx))
	require.NoError(t, b.Prepare(ctx))
	require.Equal(t, 1, b.Status().RestoredQuarantines)
	g, err := d.AdvanceAntiDistillationGeneration(ctx, "recover-fixture", true)
	require.NoError(t, err)
	a.engine.ReleaseQuarantines()
	require.NoError(t, a.GenerationApplied(ctx, g))
	require.NoError(t, b.Sync(ctx))
	require.NoError(t, a.Seal(ctx))
	require.NoError(t, b.Prepare(ctx))
	require.NoError(t, b.Promote(ctx))
	require.Equal(t, 1, countWarmUA(b.engine))
	require.Zero(t, b.Status().RestoredQuarantines)
}

func TestWarmReleaseAfterOldSealDoesNotRequireOldProcess(t *testing.T) {
	db := testRecoveryDB(t)
	ctx := t.Context()
	a := newTestRecovery(db, "enforce")
	b := newTestRecovery(db, "enforce")
	require.NoError(t, a.Activate(ctx))
	_, h := a.engine.BeginTurn(observation(1))
	finishTestTurn(a.engine, h)
	require.NoError(t, a.BeginHandoff(ctx))
	require.NoError(t, b.Prepare(ctx))
	require.NoError(t, a.Seal(ctx))
	_, err := db.AdvanceAntiDistillationGeneration(ctx, "recover-fixture", true)
	require.NoError(t, err)
	require.NoError(t, b.Sync(ctx))
	require.NoError(t, b.Prepare(ctx))
	require.NoError(t, b.Promote(ctx))
	require.Equal(t, 1, countWarmUA(b.engine))
	require.Zero(t, b.Status().RestoredQuarantines)
}

func TestWarmConcurrentTwoLanesKeepIndependentReceipts(t *testing.T) {
	db := testRecoveryDB(t)
	ctx := t.Context()
	old := newTestRecovery(db, "enforce")
	next := newTestRecovery(db, "enforce")
	cfg := old.engine.Config()
	cfg.Mode = antidistill.ModeMonitor
	old.engine.UpdateConfig(cfg)
	next.engine.UpdateConfig(cfg)
	require.NoError(t, old.Startup(ctx, true))
	require.NoError(t, old.BeginHandoff(ctx))
	require.NoError(t, next.Prepare(ctx))
	start := make(chan struct{})
	finished := make(chan bool, 24)
	for i := 0; i < 24; i++ {
		engine := old.engine
		if i%2 == 0 {
			engine = next.engine
		}
		go func(e *antidistill.Engine, n int) {
			<-start
			in := observation(n)
			in.UserAgent = fmt.Sprintf("neutral-fixture-%d", n%4)
			d, h := e.BeginTurn(in)
			finishTestTurn(e, h)
			finishTestTurn(e, h)
			finished <- !d.Blocked
		}(engine, i)
	}
	close(start)
	require.NoError(t, old.Flush(ctx))
	require.NoError(t, next.Prepare(ctx))
	for i := 0; i < 24; i++ {
		require.True(t, <-finished)
	}
	require.NoError(t, old.Seal(ctx))
	require.NoError(t, next.Promote(ctx))
	require.NoError(t, next.Promote(ctx))
	got := map[antidistill.WarmReceipt]bool{}
	boot := map[uint64]bool{}
	for _, s := range next.engine.SnapshotWarm(time.Now()).Shards {
		for _, g := range s.Groups {
			if g.UA == 0 {
				continue
			}
			for _, p := range g.Points {
				require.NotZero(t, p.Receipt.Sequence)
				require.False(t, got[p.Receipt])
				got[p.Receipt] = true
				boot[p.Receipt.Boot] = true
			}
		}
	}
	require.Len(t, boot, 2)
	require.Len(t, got, 24)
}

func TestWarmRemoteControlOffAndTwoObservers(t *testing.T) {
	d := testRecoveryDB(t)
	ctx := t.Context()
	r := newTestRecovery(d, "off")
	require.NoError(t, r.Startup(ctx, false))
	other := r.engine.NewWarmShadow()
	r.applyReset = func() { r.engine.Reset(); other.Reset() }
	r.applyRelease = func() { r.engine.ReleaseQuarantines(); other.ReleaseQuarantines() }
	g, err := d.AdvanceAntiDistillationGeneration(ctx, "recover-fixture", false)
	require.NoError(t, err)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if n == 0 {
				assert.NoError(t, r.ApplyDurableGeneration(ctx, g))
			} else {
				assert.NoError(t, r.Sync(ctx))
			}
		}(i)
	}
	wg.Wait()
	require.EqualValues(t, 1, r.engine.WarmControlChange())
	require.EqualValues(t, 1, other.WarmControlChange())
	_, h := r.engine.BeginTurn(observation(1))
	finishTestTurn(r.engine, h)
	require.NoError(t, r.ApplyDurableGeneration(ctx, g))
	require.Equal(t, 1, countWarmUA(r.engine))
	g, err = d.AdvanceAntiDistillationGeneration(ctx, "recover-fixture", true)
	require.NoError(t, err)
	require.NoError(t, r.Sync(ctx))
	require.NoError(t, r.ApplyDurableGeneration(ctx, g))
	require.Equal(t, 1, countWarmUA(r.engine))
	require.EqualValues(t, 2, other.WarmControlChange())
	require.Equal(t, g.Reset, r.Status().ResetEpoch)
	require.Equal(t, "off", r.Status().Phase)
}

func TestWarmPrepareAfterResetIsActuallyAttached(t *testing.T) {
	d := testRecoveryDB(t)
	ctx := t.Context()
	old := newTestRecovery(d, "enforce")
	next := newTestRecovery(d, "enforce")
	require.NoError(t, old.Startup(ctx, true))
	require.ErrorIs(t, next.Startup(ctx, true), database.ErrRecoveryFence)
	g, err := d.AdvanceAntiDistillationGeneration(ctx, "recover-fixture", false)
	require.NoError(t, err)
	require.NoError(t, old.ApplyDurableGeneration(ctx, g))
	_, h := old.engine.BeginTurn(observation(2))
	finishTestTurn(old.engine, h)
	require.NoError(t, old.BeginHandoff(ctx))
	require.NoError(t, next.Prepare(ctx))
	require.True(t, next.engine.WarmShadowIs(next.preview))
	require.NotZero(t, next.Status().PreparedSeq)
	require.Equal(t, 1, countWarmUA(next.preview))
	require.NoError(t, next.Prepare(ctx))
}

func TestWarmFencedOwnerStillAppliesRemoteControl(t *testing.T) {
	d := testRecoveryDB(t)
	ctx := t.Context()
	old := newTestRecovery(d, "enforce")
	b := newTestRecovery(d, "enforce")
	require.NoError(t, old.Activate(ctx))
	require.NoError(t, old.BeginHandoff(ctx))
	require.NoError(t, b.Prepare(ctx))
	require.NoError(t, old.Seal(ctx))
	require.NoError(t, b.Promote(ctx))
	_, h := old.engine.BeginTurn(observation(1))
	finishTestTurn(old.engine, h)
	require.ErrorIs(t, old.Sync(ctx), database.ErrRecoveryOwnershipLost)
	require.Equal(t, "fenced", old.Status().Phase)
	require.Equal(t, 1, countWarmUA(old.engine))
	g, err := d.AdvanceAntiDistillationGeneration(ctx, "recover-fixture", false)
	require.NoError(t, err)
	require.NoError(t, b.ApplyDurableGeneration(ctx, g))
	require.NoError(t, old.Sync(ctx))
	require.Zero(t, countWarmUA(old.engine))
	require.Equal(t, "fenced", old.Status().Phase)
	require.NoError(t, old.Sync(ctx))
	require.NoError(t, b.Flush(ctx))
	require.Equal(t, "active", b.Status().Phase)
}

func TestWarmUnprovenLeaseExpiresAtInferenceWithLocalHistory(t *testing.T) {
	d := testRecoveryDB(t)
	ctx := t.Context()
	old := newTestRecovery(d, "enforce")
	next := newTestRecovery(d, "enforce")
	require.NoError(t, old.Activate(ctx))
	_, h := old.engine.BeginTurn(observation(1))
	finishTestTurn(old.engine, h)
	snapshot := old.engine.SnapshotWarm(time.Now())
	require.NotEmpty(t, snapshot.Shards[1].Groups)
	for i := range snapshot.Shards[1].Groups {
		g := &snapshot.Shards[1].Groups[i]
		if g.UA != 0 {
			g.Points[0].Cached = 0
			g.Q = &antidistill.WarmQ{Until: time.Now().Add(4 * time.Minute).UnixNano(), Score: 75}
		}
	}
	old.engine.Reset()
	old.engine.RestoreWarm(snapshot, time.Now(), true)
	require.NoError(t, old.Seal(ctx))
	clock := time.Now()
	next.clock = func() time.Time { return clock }
	require.NoError(t, next.Activate(ctx))
	require.NotZero(t, next.Status().RestoredQuarantines)
	_, h = next.engine.BeginTurn(antidistill.RequestInput{APIKeyID: 1, ClientIP: "192.0.2.4", UserAgent: "second-neutral", Model: "fixture", MessageCount: 1, PromptText: "review this memo", Now: time.Now()})
	finishTestTurn(next.engine, h)
	require.Equal(t, 2, countWarmUA(next.engine))
	short, cancel := context.WithCancel(ctx)
	cancel()
	require.Error(t, next.Sync(short))
	d1, _ := next.engine.BeginTurn(observation(2))
	require.True(t, d1.Blocked)
	clock = clock.Add(database.RecoveryWriterTimeout + time.Second)
	// No status read, background tick, successful DB request, or admin signal
	// occurs between expiry and this turn.
	d2, h2 := next.engine.BeginTurn(observation(2))
	require.False(t, d2.Blocked)
	require.Equal(t, 1, countWarmUA(next.engine))
	finishTestTurn(next.engine, h2)
	require.Equal(t, "lease_expired", next.Status().Quality)
	require.NoError(t, next.Flush(ctx))
	require.Equal(t, 2, countWarmUA(next.engine))
}

func TestWarmPipelineThroughputAtFlushCadence(t *testing.T) {
	if os.Getenv("CODEX2API_WARM_MEASURE") != "1" {
		t.Skip("opt-in local throughput test")
	}
	db := testRecoveryDB(t)
	ctx := t.Context()
	for _, mode := range []string{"off", "enforce", "shadow"} {
		cfg := antidistill.DefaultConfig()
		cfg.Enabled = true
		cfg.Mode = antidistill.ModeMonitor
		cfg.VirtualPipelineMode = antidistill.VirtualPipelineModeEnforce
		e := antidistill.NewEngine(cfg)
		controller := newEngineRecovery(db, "capacity-"+mode, e)
		require.NoError(t, controller.SetMode(mode))
		require.NoError(t, controller.Startup(ctx, false))
		frames := make([]antidistill.RequestInput, 256)
		for i := range frames {
			in := observation(i)
			in.APIKeyID = int64(1 + i%16)
			in.UserAgent = fmt.Sprintf("sample-app-%d", i/16)
			in.SystemStableBytes = 4096
			in.SystemStableTokens = 120
			in.SystemSkeletonHash = [16]byte{byte(i%4 + 1)}
			in.MessageCount = 1
			frames[i] = in
		}
		send := func() {
			for i, in := range frames {
				in.Now = time.Now()
				_, h := e.BeginTurn(in)
				e.FinishTurn(h, antidistill.TurnOutcome{Now: time.Now(), Delivered: true, HasUsage: true, PromptTokens: 1900, CompletionTokens: 400, CachedTokens: i % 4 * 50, ReasoningTokens: 10})
			}
		}
		for i := 0; i < 12; i++ {
			send()
		}
		if mode == "shadow" {
			require.NoError(t, controller.Seal(ctx))
			e = antidistill.NewEngine(cfg)
			controller = newEngineRecovery(db, "capacity-"+mode, e)
			require.NoError(t, controller.SetMode(mode))
			require.NoError(t, controller.Startup(ctx, false))
		}
		var durations []time.Duration
		var flushes []time.Duration
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for i := 0; i < 7; i++ {
			start := time.Now()
			send()
			durations = append(durations, time.Since(start))
			start = time.Now()
			require.NoError(t, controller.Flush(ctx))
			flushes = append(flushes, time.Since(start))
		}
		runtime.ReadMemStats(&after)
		slices.Sort(durations)
		slices.Sort(flushes)
		t.Logf("warm_dispatch mode=%s keys=16 lookup_and_delivery_iterations=1792 per_batch=256 median_turns_per_sec=%.0f flush_median_ms=%.2f flush_max_ms=%.2f process_alloc_per_iteration_including_flush=%d", mode, 256/durations[3].Seconds(), float64(flushes[3])/float64(time.Millisecond), float64(flushes[6])/float64(time.Millisecond), (after.TotalAlloc-before.TotalAlloc)/1792)
	}
}
