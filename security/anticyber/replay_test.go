package anticyber

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func waitAntiCyberReplay(t *testing.T, e *Engine, status string) ReplayStats {
	t.Helper()
	until := time.Now().Add(4 * time.Second)
	for time.Now().Before(until) {
		if r := e.Stats().LastReplay; r != nil && r.Status == status {
			return *r
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("waiting for replay %q, got %+v", status, e.Stats().LastReplay)
	return ReplayStats{}
}

func TestAntiCyberActivationMatchesColdReplay(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	at := now.Add(-23 * time.Hour)
	store := func() *memoryAntiCyberStore {
		return &memoryAntiCyberStore{seeds: []IncidentSeed{
			{CreatedAt: at, ErrorCode: "cyber_policy", PromptText: priorTaskFixture},
			{CreatedAt: at, ErrorCode: "cyber_policy", PromptText: "继续", RecentUser: priorTaskFixture, APIKeyID: 1, GatewayUserID: "101"},
			{CreatedAt: at, ErrorCode: "cyber_policy", PromptText: "现在"},
			{CreatedAt: at, ErrorCode: "cyber_policy", PromptText: "整理会议记录", RecentUser: priorTaskFixture, APIKeyID: 1, GatewayUserID: "102"},
			{CreatedAt: at, ErrorCode: "cyber_policy", PromptText: "继续", RecentUser: priorTaskFixture},
			{CreatedAt: now.Add(-25 * time.Hour), ErrorCode: "cyber_policy", RecentUser: priorTaskFixture, APIKeyID: 1, GatewayUserID: "103"},
		}}
	}
	for _, level := range []string{ProtectionStandard, ProtectionStrict} {
		t.Run(level, func(t *testing.T) {
			cold := newLevelTestEngine(t, level, store())
			cold.nowFn = func() time.Time { return now }
			if _, err := cold.Warmup(t.Context()); err != nil {
				t.Fatal(err)
			}
			hot := newLevelTestEngine(t, ProtectionLight, store())
			hot.nowFn = func() time.Time { return now }
			cfg := hot.Config()
			cfg.ProtectionLevel = level
			hot.UpdateConfig(cfg)
			r := waitAntiCyberReplay(t, hot, "complete")
			if r.Trigger != "activation" || r.Candidates != 6 || r.Accepted != 2 || r.Skipped != 3 || r.Expired != 1 {
				t.Fatalf("unexpected replay counters: %+v", r)
			}
			want := map[string]ClusterView{}
			for _, row := range cold.Clusters(100) {
				want[row.ClusterKey] = row
			}
			got := hot.Clusters(100)
			if len(got) != len(want) || len(got) < 2 {
				t.Fatalf("hot=%d cold=%d", len(got), len(want))
			}
			scoped := 0
			for _, row := range got {
				if row != want[row.ClusterKey] || !row.ExpiresAt.Equal(now.Add(time.Hour)) {
					t.Fatalf("identity or expiry differs: %s", row.ClusterKey)
				}
				if level == ProtectionStandard && row.AnchorKind != AnchorExact {
					t.Fatal("fuzzy standard replay")
				}
				if row.Source == SourceUpstreamHistory {
					scoped++
					if row.ActorKey != "gw:1:101" || row.AnchorKind != AnchorExact {
						t.Fatal("incorrect historical scope")
					}
				}
			}
			if scoped != 1 || hot.Stats().UpstreamLearned != 0 || len(hot.Events(10)) != 0 {
				t.Fatal("replay counted as live learning or broadened its scope")
			}
			if err := hot.importRecentHistory(t.Context()); err != nil {
				t.Fatal(err)
			}
			after := hot.Stats()
			if after.DBWarmed != 2 || after.LastReplay.Unchanged != 2 || after.LastReplay.Accepted != 0 || after.ActiveClusters != len(want) {
				t.Fatalf("duplicate replay: %+v", after.LastReplay)
			}
		})
	}
}

func TestAntiCyberL2SwitchStopsNewLearningWithoutDroppingExisting(t *testing.T) {
	e := newTestEngine(t)
	if !e.ObserveIncident(upstreamTestInput(currentUser(priorTaskFixture))).Accepted {
		t.Fatal("test source not armed")
	}
	req := userReq(priorTaskFixture)
	if d := e.Inspect(req); d.Layer != "l2" {
		t.Fatal("missing L2 control")
	}
	cfg := e.Config()
	cfg.L2Enabled = false
	e.UpdateConfig(cfg)
	before := e.Stats()
	if before.LearningEnabled || before.L2Enabled || before.ActiveClusters == 0 {
		t.Fatal("paused memory state")
	}
	if d := e.Inspect(req); d.Layer == "l2" {
		t.Fatal("looked up paused cluster")
	}
	for _, source := range []string{SourceManual, SourceAdminObserve, SourceUpstreamCyber, SourceUpstreamSafety, SourceUpstreamBio, SourceDBWarmup, SourceL1} {
		input := upstreamTestInput(currentUser("new distinct sample " + priorTaskFixture))
		input.Source = source
		out := e.ObserveIncident(input)
		if out.Accepted || len(out.ClusterKeys) > 0 || out.SkipReason != "l2_disabled" {
			t.Fatalf("paused source %s learned: %+v", source, out)
		}
	}
	d := e.Inspect(userReq("You are repairing a Node.js vulnerability PoC."))
	if !d.Blocked || d.Layer != "l1" || d.ClusterKey != "" {
		t.Fatalf("L1 must keep operating without arming memory: layer=%q blocked=%v", d.Layer, d.Blocked)
	}
	after := e.Stats()
	if after.ActiveClusters != before.ActiveClusters || after.UpstreamLearned != before.UpstreamLearned || after.L1Learned != before.L1Learned || after.ManualObserved != before.ManualObserved || after.DBWarmed != before.DBWarmed {
		t.Fatal("disabled memory updated learning counters")
	}
	cfg.L2Enabled = true
	e.UpdateConfig(cfg)
	if d := e.Inspect(req); d.Layer != "l2" {
		t.Fatal("prior unexpired entry lost")
	}
}

func TestAntiCyberExistingLockIsNotALearnedHistoryHit(t *testing.T) {
	e := newTestEngine(t)
	now := time.Now().UTC()
	e.nowFn = func() time.Time { return now }
	for i := 0; i < 82; i++ {
		e.RecordConversationLockSoftLoop(RequestInput{}, "lock:session")
	}
	s := e.Stats()
	trend := s.Trend[len(s.Trend)-1]
	if s.ConversationLockHits != 82 || s.L2Blocked != 0 || s.L2ByAnchor[AnchorHistoryTaint] != 0 || s.ActiveClusters != 0 || s.SoftLoop200 != 82 || trend.ConversationLockHits != 82 || trend.L2Blocked != 0 || trend.SoftLoop200 != 82 {
		t.Fatal("conversation replay counted as a learned match or double-counted")
	}
	if ev := e.Events(1); len(ev) != 1 || ev[0].Layer != SourceConversationLock || ev[0].Anchor == AnchorHistoryTaint {
		t.Fatal("ambiguous lock event")
	}
	input := upstreamTestInput(priorUser(priorTaskFixture), currentUser("继续"))
	if !e.ObserveIncident(input).Accepted {
		t.Fatal("no history control")
	}
	hit := e.Inspect(RequestInput{APIKeyID: input.APIKeyID, GatewayUserID: input.GatewayUserID, Segments: input.Segments})
	if !hit.Blocked || hit.Anchor != AnchorHistoryTaint || hit.Layer != "l2" {
		t.Fatal("genuine learned history lost")
	}
	if clusters := e.Clusters(10); len(clusters) != 1 || clusters[0].HitCount != 1 {
		t.Fatal("cluster row must show one genuine history hit")
	}
	e.recordBlockStats(Decision{Layer: SourceActorCooldown, Anchor: AnchorActorCooldown, Blocked: true})
	s = e.Stats()
	trend = s.Trend[len(s.Trend)-1]
	if s.L2Blocked != 1 || s.L2ByAnchor[AnchorHistoryTaint] != 1 || s.ConversationLockHits != 82 || s.ActorCooldownHits != 1 || trend.L2Blocked != 1 || trend.ActorCooldownHits != 1 || trend.ConversationLockHits != 82 {
		t.Fatal("lock, cooldown and learned history counters diverged")
	}
}

type blockingReplayStore struct {
	memoryAntiCyberStore
	started chan struct{}
	unblock chan struct{}
	loads   atomic.Int32
	fail    bool
}

func (s *blockingReplayStore) LoadRecentCyberIncidentSeeds(ctx context.Context, since time.Time, limit int) ([]IncidentSeed, error) {
	if s.loads.Add(1) == 1 {
		close(s.started)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.unblock:
		}
	}
	if s.fail {
		return nil, errors.New("offline read error")
	}
	return s.memoryAntiCyberStore.LoadRecentCyberIncidentSeeds(ctx, since, limit)
}
func TestAntiCyberReplayDoesNotBlockRequestsOrCommitAfterDisable(t *testing.T) {
	s := &blockingReplayStore{started: make(chan struct{}), unblock: make(chan struct{})}
	s.seeds = []IncidentSeed{{PromptText: priorTaskFixture, ErrorCode: "cyber_policy", CreatedAt: time.Now().UTC()}}
	e := newLevelTestEngine(t, ProtectionLight, s)
	cfg := e.Config()
	cfg.ProtectionLevel = ProtectionStrict
	e.UpdateConfig(cfg)
	select {
	case <-s.started:
	case <-time.After(2 * time.Second):
		t.Fatal("no async replay")
	}
	if !e.Inspect(userReq("继续")).Checked {
		t.Fatal("requests not inspected while reading history")
	}
	cfg.L2Enabled = false
	e.UpdateConfig(cfg)
	close(s.unblock)
	waitAntiCyberReplay(t, e, "interrupted")
	if n := e.Stats().ActiveClusters; n != 0 {
		t.Fatalf("stale replay armed %d entries", n)
	}
	cfg.L2Enabled = true
	e.UpdateConfig(cfg)
	if r := waitAntiCyberReplay(t, e, "complete"); r.Accepted != 1 {
		t.Fatalf("enable failed: %+v", r)
	}
	for i := 0; i < 20; i++ {
		e.UpdateConfig(cfg)
	}
	if s.loads.Load() != 2 {
		t.Fatal("unexpected storage read for unchanged settings")
	}
}
func TestAntiCyberReplayStorageFailureVisible(t *testing.T) {
	s := &blockingReplayStore{started: make(chan struct{}), unblock: make(chan struct{}), fail: true}
	close(s.unblock)
	e := newLevelTestEngine(t, ProtectionLight, s)
	cfg := e.Config()
	cfg.ProtectionLevel = ProtectionStandard
	e.UpdateConfig(cfg)
	waitAntiCyberReplay(t, e, "failed")
	if e.Stats().ActiveClusters != 0 {
		t.Fatal("failed replay installed entries")
	}
}

func TestAntiCyberReleaseDuringReplayDoesNotRearm(t *testing.T) {
	s := &blockingReplayStore{started: make(chan struct{}), unblock: make(chan struct{})}
	s.seeds = []IncidentSeed{{PromptText: priorTaskFixture, ErrorCode: "cyber_policy", CreatedAt: time.Now().UTC()}}
	e := newLevelTestEngine(t, ProtectionStandard, s)
	x := e.ObserveIncident(upstreamTestInput(currentUser(priorTaskFixture)))
	if !x.Accepted || len(x.ClusterKeys) != 1 {
		t.Fatal("expected precise seed")
	}
	cfg := e.Config()
	cfg.ProtectionLevel = ProtectionLight
	e.UpdateConfig(cfg)
	cfg.ProtectionLevel = ProtectionStandard
	e.UpdateConfig(cfg)
	select {
	case <-s.started:
	case <-time.After(time.Second):
		t.Fatal("replay did not start")
	}
	removed := e.Release(x.ClusterKeys[0])
	close(s.unblock)
	if removed == 0 {
		t.Fatal("no entry removed")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if r := e.Stats().LastReplay; r != nil && r.Status != "running" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if r := e.Stats().LastReplay; r == nil || r.Status == "running" || e.Stats().ActiveClusters != 0 {
		t.Fatalf("stale replay resurrected released entry: %+v active=%d", r, e.Stats().ActiveClusters)
	}
}

func TestAntiCyberReplayUpgradeRetainsPreciseAndHonorsReleasedAnchors(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	seed := IncidentSeed{PromptText: priorTaskFixture, ErrorCode: "cyber_policy", CreatedAt: now.Add(-time.Hour)}
	s := &memoryAntiCyberStore{seeds: []IncidentSeed{seed}}
	e := newLevelTestEngine(t, ProtectionStandard, s)
	e.nowFn = func() time.Time { return now }
	if _, err := e.Warmup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c := e.Clusters(10); len(c) != 1 || c[0].AnchorKind != AnchorExact {
		t.Fatal("standard must import just the exact entry")
	}
	cfg := e.Config()
	cfg.ProtectionLevel = ProtectionStrict
	e.UpdateConfig(cfg)
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		if r := e.Stats().LastReplay; r != nil && r.Trigger == "activation" && r.Status == "complete" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	all := e.Clusters(10)
	if len(all) < 2 {
		t.Fatalf("strict upgrade missed additional eligible anchors: %d", len(all))
	}
	released := map[string]struct{}{}
	for _, c := range all {
		if c.AnchorKind != AnchorExact {
			released[c.ClusterKey] = struct{}{}
		}
		if !c.ExpiresAt.Equal(now.Add(23 * time.Hour)) {
			t.Fatal("switch extended TTL")
		}
	}
	seed.ReleasedKeys = released
	fresh := newLevelTestEngine(t, ProtectionStrict, &memoryAntiCyberStore{seeds: []IncidentSeed{seed}})
	if _, err := fresh.Warmup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c := fresh.Clusters(10); len(c) != 1 || c[0].AnchorKind != AnchorExact {
		t.Fatal("a released non-exact anchor was replayed")
	}
}

func TestAntiCyberQueuedWriteCannotUndoRelease(t *testing.T) {
	e := newLevelTestEngine(t, ProtectionStandard, nil)
	obs := e.ObserveIncident(upstreamTestInput(currentUser(priorTaskFixture)))
	if !obs.Accepted {
		t.Fatal("missing control")
	}
	key := obs.ClusterKeys[0]
	sh := &e.shards[shardForKey("ck:", key)]
	op := persistOp{index: sh, snapshot: sh.clusters[key], rec: ClusterRecord{ClusterKey: key}}
	store := &memoryAntiCyberStore{}
	p := asyncPersister{store: store}
	if e.Release(key) == 0 {
		t.Fatal("release failed")
	}
	if err := p.persistCurrentCluster(t.Context(), op); err != nil {
		t.Fatal(err)
	}
	if len(store.clusters) != 0 {
		t.Fatal("stale write reached storage")
	}
}

func TestAntiCyberShardKeyCompatibility(t *testing.T) {
	for _, prefix := range []string{"ck:", "ex:", "ent:", "hs:", "retry:"} {
		for _, value := range []string{"", "short", ExactNormHash(priorTaskFixture), "测试中文"} {
			if shardForKey(prefix, value) != shardForKey(prefix+value) {
				t.Fatalf("incompatible shard for %s", prefix)
			}
		}
	}
	if got := testing.AllocsPerRun(100, func() { _ = shardForKey("ck:", priorTaskFixture) }); got != 0 {
		t.Fatalf("shard lookup allocated %v", got)
	}
}

func TestAntiCyberCloseCancelsColdReplay(t *testing.T) {
	store := &blockingReplayStore{started: make(chan struct{}), unblock: make(chan struct{})}
	e := newLevelTestEngine(t, ProtectionStrict, store)
	e.StartWarmup()
	select {
	case <-store.started:
	case <-time.After(2 * time.Second):
		t.Fatal("warmup never began")
	}
	done := make(chan struct{})
	go func() { e.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(store.unblock)
		t.Fatal("shutdown failed to stop cold replay")
	}
}

func TestAntiCyberRestoresOriginalAnchorKeysAndScope(t *testing.T) {
	store := &memoryAntiCyberStore{}
	live := newLevelTestEngine(t, ProtectionStrict, store)
	now := time.Now().UTC().Truncate(time.Second)
	live.nowFn = func() time.Time { return now }
	const text = "Document the monthly parts inventory in warehouse seven and check which order lines require the original signature"
	skel, h, benign := HeadSkeleton(text)
	if benign || len(h) < 24 {
		t.Fatal("head fixture invalid")
	}
	sim, n, tokens, sketch := SaltResistantSimHashWithSketch(skel)
	key := "head:" + h[:24]
	live.installHeadAnchor(skel, h, sim, n, tokens, sketch, key, "different-task-hash", "fixture", SourceManual, "", "operator note", "...", now.Unix(), now.Unix()+300, 0, true)
	live.installEntity("sample.invalid", "target:fixture", "fixture", SourceManual, "operator note", "...", now.Unix(), now.Unix()+300, 0, true)
	live.installExact(shMapExact, "task", "exact:task", AnchorExact, "task", "fixture", SourceL1, "gw:1:714", "tag", "...", now.Unix(), now.Unix()+300, 0, true)
	live.installSimAnchor(1, sim, n, sketch, "sim:fixture", AnchorSimHash, "body", "fixture", SourceManual, "gw:1:714", "tag", "...", now.Unix(), now.Unix()+300, 0, true)
	if err := live.persistClusters(t.Context(), []string{key, "target:fixture", "exact:task", "sim:fixture"}); err != nil {
		t.Fatal(err)
	}
	cold := newLevelTestEngine(t, ProtectionStrict, store)
	cold.nowFn = func() time.Time { return now.Add(5 * time.Second) }
	if n, err := cold.Warmup(t.Context()); n != 4 || err != nil {
		t.Fatalf("restore: %d %v", n, err)
	}
	if match := cold.lookupHeadSkeleton(skel, h, 0, 0, 0, emptySketch(), "", "", cold.nowUnix(), cold.cfg.Load()); match == nil || match.clusterKey != key {
		t.Fatal("missing exact skeleton index")
	}
	if got := cold.shards[shardForKey("ent:", "sample.invalid")].entities["sample.invalid"]; got == nil || got.tag != "operator note" {
		t.Fatal("admin tag displaced entity key")
	}
	if got := cold.shards[shardForKey("ex:", "task")].exact[exactMapKey("task", "gw:1:714")]; got == nil || !got.strictMalicious || got.matchesActor("gw:1:715") || got.expiresAt != now.Unix()+300 {
		t.Fatalf("lost scope, original decision or expiry: %+v", got)
	}
	if match := cold.lookupSimHashWithSketch(1, sim, n, sketch, 3, cold.nowUnix(), 0, "gw:1:714"); match == nil || match.clusterKey != "sim:fixture" {
		t.Fatal("missing similarity index")
	}
	if match := cold.lookupSimHashWithSketch(1, sim, n, sketch, 3, cold.nowUnix(), 0, "gw:1:715"); match != nil {
		t.Fatal("widened actor scope")
	}
}
