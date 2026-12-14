package antidistill

import (
	"container/heap"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQuarantineHitRepairsDeadlineHeapAndNeverShortens(t *testing.T) {
	cfg := compileConfig(blockConfig())
	now := testTime.UnixNano()
	hit := &quarantine{until: now + int64(time.Second)}
	idle := &quarantine{until: now + 2*int64(time.Second)}
	var h deadlineHeap
	heap.Push(&h, hit)
	heap.Push(&h, idle)
	h.renewHit(hit, now, cfg)
	h.renewHit(hit, now-int64(time.Second), cfg)
	require.Equal(t, now+int64(time.Duration(cfg.BlockCooldownSeconds)*time.Second), hit.deadline())
	require.Same(t, idle, heap.Pop(&h))
	require.Len(t, h, 1)
	require.Equal(t, 0, hit.heapIdx)
}

func TestRecoveredPipelineAndUAQuarantineRenewOnlyOnEnforcement(t *testing.T) {
	now := testTime
	c := recoveryConfig()
	c.BlockCooldownSeconds = 600
	e := NewEngine(c)
	initial := recoveryFixture(t, e, now)
	e.RestoreWarm(initial, now, true)
	cfg := compileConfig(c)
	k := &e.keys[1]
	ua, pipe := initial.Shards[1].Groups[0], initial.Shards[1].Groups[1]
	keys := []pipelineKey{pipe.identity().pipeline}
	// Retain the recovered observations, then install a fresh quarantine.
	k.keys[1].Value.(*keyAggregate).revokePipelineQuarantineLocked(keys[0])
	installed := k.installPipelineQuarantine(1, actorMeta{}, keys[0], 75, nil, 0, now.UnixNano(), cfg)
	require.NotNil(t, installed)
	require.Equal(t, now.Add(300*time.Second).UnixNano(), installed.deadline())
	at := now.Add(40 * time.Second)
	monitor := *cfg
	monitor.Mode = ModeMonitor
	q, _ := k.checkUAProfile(1, ua.UA, false, true, at.UnixNano(), &monitor)
	require.Equal(t, ua.Q.Until, q.deadline())
	shadow := *cfg
	shadow.VirtualPipelineMode = VirtualPipelineModeShadow
	require.Nil(t, k.checkVirtualPipelines(1, keys, false, at.UnixNano(), &shadow).quarantine)
	q, _ = k.checkUAProfile(1, ua.UA, false, true, at.UnixNano(), cfg)
	pipelineDeadline := at.Add(300 * time.Second).UnixNano()
	uaDeadline := at.Add(600 * time.Second).UnixNano()
	require.Equal(t, uaDeadline, q.deadline())
	require.Equal(t, pipelineDeadline, k.checkVirtualPipelines(1, keys, false, at.UnixNano(), cfg).quarantine.deadline())
	restarted := NewEngine(c)
	restarted.RestoreWarm(e.SnapshotWarm(at), at.Add(time.Second), true)
	gotUA, gotPipe := warmByKind(restarted, at.Add(time.Second))
	require.Equal(t, uaDeadline, gotUA.Q.Until)
	require.Equal(t, pipelineDeadline, gotPipe.Q.Until)
}

func TestWarmMergeKeepsLocallyRenewedQuarantines(t *testing.T) {
	now := testTime
	c := recoveryConfig()
	e := NewEngine(c)
	older := recoveryFixture(t, e, now)
	// The two images overlap. Production assigns a receipt to each delivered
	// observation so a handoff can deduplicate it across the images.
	for _, group := range older.Shards[1].Groups {
		for i := range group.Points {
			group.Points[i].Receipt = WarmReceipt{Boot: 1, Sequence: uint64(i + 1)}
		}
	}
	e.RestoreWarm(older, now, true)
	at := now.Add(20 * time.Second)
	cfg := compileConfig(c)
	sh := &e.keys[1]
	ua, pipe := older.Shards[1].Groups[0], older.Shards[1].Groups[1]
	q, _ := sh.checkUAProfile(1, ua.UA, false, true, at.UnixNano(), cfg)
	require.NotNil(t, q)
	q.hits.Add(1)
	pipeline := sh.checkVirtualPipelines(1, []pipelineKey{pipe.identity().pipeline}, false, at.UnixNano(), cfg).quarantine
	require.NotNil(t, pipeline)
	pipeline.hits.Add(1)
	expectedUA, expectedPipe := warmByKind(e, at)
	require.Greater(t, expectedUA.Q.Until, ua.Q.Until)
	require.Greater(t, expectedPipe.Q.Until, pipe.Q.Until)

	_, quality := e.RestoreWarm(older, at.Add(time.Second), true)
	require.Equal(t, "warm", quality)
	gotUA, gotPipe := warmByKind(e, at.Add(time.Second))
	require.Equal(t, expectedUA.Q, gotUA.Q)
	require.Equal(t, expectedPipe.Q, gotPipe.Q)
}

func TestSharedQuarantineRenewalUsesItsOwnIndex(t *testing.T) {
	c := blockConfig()
	c.BlockCooldownSeconds = 300
	cfg := compileConfig(c)
	e := NewEngine(c)
	now := testTime.UnixNano()
	hit := testTime.Add(299 * time.Second).UnixNano()
	want := testTime.Add(599 * time.Second).UnixNano()
	k := &e.keys[1]
	template := k.installTemplateQuarantine(1, actorMeta{}, 42, 75, 0, now, cfg)
	q, _ := k.checkTemplate(1, 42, hit, cfg)
	require.Same(t, template, q)
	require.Equal(t, want, q.deadline())
	agg := k.keys[1].Value.(*keyAggregate)
	ua := &quarantine{until: now + int64(300*time.Second)}
	agg.uaQuarantines = map[uint64]*quarantine{7: ua}
	heap.Push(&agg.uaDeadlines, ua)
	require.Same(t, ua, k.checkUAStateless(1, 7, hit, cfg))
	require.Equal(t, want, ua.deadline())

	fp := fingerprint{context: 42, digest: promptDigest{1}}
	cross := &e.crossIP[crossIPShardIndex(1, fp.context)]
	shared := cross.installPromptQuarantine(1, actorMeta{}, fp, fp.digest, promptDigest{}, 75, 0, now, cfg)
	p := preparedRequest{prompt: fp}
	require.Same(t, shared, cross.checkSignals(1, 2, p, hit, cfg, false).promptQuarantine)
	require.Equal(t, now+int64(300*time.Second), shared.deadline(), "same-session bypass cannot renew")
	require.Same(t, shared, cross.checkSignals(1, 2, p, hit, cfg, true).promptQuarantine)
	require.Equal(t, want, shared.deadline())
}

func TestConcurrentQuarantineHitsKeepLatestDeadline(t *testing.T) {
	c := blockConfig()
	c.BlockCooldownSeconds = 300
	cfg := compileConfig(c)
	e := NewEngine(c)
	s := &e.keys[1]
	start := testTime.UnixNano()
	q := s.installTemplateQuarantine(1, actorMeta{}, 7, 75, 0, start, cfg)
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			hit := start + int64(time.Duration(i)*time.Second)
			entry, _ := s.checkTemplate(1, 7, hit, cfg)
			if entry != q || entry.deadline() < hit+int64(300*time.Second) {
				t.Error("concurrent match lost its renewed deadline")
			}
		})
	}
	wg.Wait()
	require.Equal(t, start+int64(363*time.Second), q.deadline())
	require.Len(t, s.keys[1].Value.(*keyAggregate).templateDeadlines, 1)
}
