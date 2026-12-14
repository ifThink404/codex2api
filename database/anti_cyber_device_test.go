package database

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/security/anticyber"
	"github.com/codex2api/security/promptfilter"
)

func TestAntiCyberDeviceLifecycleAcrossRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "device.db")
	open := func() *DB {
		db, err := New("sqlite", file)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Millisecond)
	key := strings.Repeat("a", 64)
	db := open()
	record := func(req string, at time.Time, threshold, hours int, expect bool) AntiCyberDeviceLock {
		x, applied, err := db.RecordAntiCyberDeviceTrigger(ctx, key, req, threshold, hours, at)
		if err != nil || applied != expect {
			t.Fatalf("record %s applied=%t err=%v", req, applied, err)
		}
		return x
	}
	first := record("request-1", now.Add(-90*24*time.Hour), 2, 2, true)
	if first.Triggers != 1 || first.Until != 0 || db.AntiCyberDeviceLocked(key, now) {
		t.Fatal("first request locked")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = open()
	record("request-1", now, 2, 2, false)
	second := record("request-2", now, 2, 2, true)
	until := now.Add(2 * time.Hour)
	if second.Triggers != 2 || second.LockCount != 1 || second.Until != until.UnixMilli() || !db.AntiCyberDeviceLocked(key, now) {
		t.Fatalf("second: %+v", second)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = open()
	if !db.AntiCyberDeviceLocked(key, now) || db.AntiCyberDeviceLocked(key, until) {
		t.Fatal("restart lost or extended deadline")
	}
	blocked := record("in-flight", now.Add(time.Hour), 2, 5, false)
	if blocked.Triggers != 2 || blocked.Until != second.Until {
		t.Fatal("in-flight request extended lock")
	}
	repeat := record("request-3", until, 20, 4, true)
	if repeat.LockCount != 2 || repeat.Triggers != 3 || repeat.Until != until.Add(4*time.Hour).UnixMilli() {
		t.Fatalf("repeat: %+v", repeat)
	}
	if ok, err := db.ReleaseAntiCyberDevice(ctx, key, second.Until, until); err != nil || ok {
		t.Fatal("stale unlock")
	}
	if ok, err := db.ReleaseAntiCyberDevice(ctx, key, repeat.Until, until); err != nil || !ok {
		t.Fatal("unlock failed")
	}
	if db.AntiCyberDeviceLocked(key, until) {
		t.Fatal("unlock not applied")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = open()
	defer db.Close()
	if db.AntiCyberDeviceLocked(key, until) {
		t.Fatal("manual release lost")
	}
	last := record("request-4", until.Add(365*24*time.Hour), 100, 1, true)
	if last.LockCount != 3 || last.Until == 0 {
		t.Fatal("previous lock forgotten after long interval")
	}
}

func TestAntiCyberDeviceCustomThresholdDedupAndConcurrentTriggers(t *testing.T) {
	file := filepath.Join(t.TempDir(), "concurrent.db")
	ctx := context.Background()
	db, err := New("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	other, err := New("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	key := strings.Repeat("b", 64)
	now := time.Now().UTC()
	for _, id := range []string{"1", "2", "1", "2"} {
		x, _, err := db.RecordAntiCyberDeviceTrigger(ctx, key, id, 3, 5, now)
		if err != nil || x.Triggers > 2 || x.Until != 0 {
			t.Fatalf("duplicate: %+v, %v", x, err)
		}
	}
	var n atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			instance := db
			if i%2 != 0 {
				instance = other
			}
			x, ok, err := instance.RecordAntiCyberDeviceTrigger(ctx, key, fmt.Sprintf("concurrent-%d", i), 3, 5, now)
			if err != nil || x.Triggers != 3 || x.LockCount != 1 {
				t.Errorf("concurrent trigger: %d/%d err=%v", x.Triggers, x.LockCount, err)
			}
			if ok {
				n.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if n.Load() != 1 {
		t.Fatalf("%d lock activations", n.Load())
	}
	for _, instance := range []*DB{db, other} {
		if err := instance.RefreshAntiCyberDevices(ctx, now); err != nil {
			t.Fatal(err)
		}
		rows, count := instance.ActiveAntiCyberDevices(now, 100)
		if count != 1 || rows[0].Until != now.Add(5*time.Hour).UnixMilli() {
			t.Fatal("wrong cached deadline")
		}
	}
	if _, _, err := db.RecordAntiCyberDeviceTrigger(ctx, "", "a", 1, 2, now); err == nil {
		t.Fatal("accepted empty identity")
	}
	if x, ok, err := db.RecordAntiCyberDeviceTrigger(ctx, strings.Repeat("c", 64), "a", 1, 2, now); err != nil || !ok || x.LockCount != 1 {
		t.Fatal("custom threshold one failed")
	}
}

// The child deliberately exits without Close or a background flush. The
// parent then opens the same SQLite database as a fresh gateway process.
func TestAntiCyberDeviceAndLearningCrashRecovery(t *testing.T) {
	const childFile = "CODEX2API_TEST_CYB_CHILD_DB"
	const prompt = "Review the quarterly internal release checklist for project Jasper 928 and prepare a draft for human approval"
	key, firstOnly := strings.Repeat("a", 64), strings.Repeat("b", 64)
	cfg := anticyber.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = anticyber.ModeEnforce
	cfg.ProtectionLevel = anticyber.ProtectionStandard
	cfg.ResponseMode = anticyber.ResponseModeBlock400
	if file := os.Getenv(childFile); file != "" {
		db, err := New("sqlite", file)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		for _, tc := range []struct{ key, id string }{{firstOnly, "one"}, {key, "a"}, {key, "b"}} {
			if _, ok, err := db.RecordAntiCyberDeviceTrigger(t.Context(), tc.key, tc.id, 2, 2, now); err != nil || !ok {
				t.Fatalf("commit %v %v", ok, err)
			}
		}
		e := anticyber.NewEngine(cfg, db)
		result := e.ObserveIncident(anticyber.IncidentInput{Source: anticyber.SourceManual, AdminObserve: true, PromptText: prompt, TTLSeconds: 300})
		if !result.Accepted || result.PersistencePending {
			t.Fatalf("no durable learning: %+v", result)
		}
		os.Exit(47)
	}
	file := filepath.Join(t.TempDir(), "crash.db")
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestAntiCyberDeviceAndLearningCrashRecovery$")
	child.Env = append(os.Environ(), childFile+"="+file)
	if output, err := child.CombinedOutput(); err == nil || child.ProcessState == nil || child.ProcessState.ExitCode() != 47 {
		t.Fatalf("child: %v %s", err, output)
	}
	db, err := New("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	rows, n := db.ActiveAntiCyberDevices(now, 10)
	if n != 1 || rows[0].DeviceKey != key || rows[0].Triggers != 2 || rows[0].Until-rows[0].LastAt != 7200000 {
		t.Fatalf("restored locks: %+v", rows)
	}
	if row, ok, err := db.RecordAntiCyberDeviceTrigger(t.Context(), firstOnly, "two", 2, 2, now); err != nil || !ok || row.LockCount != 1 {
		t.Fatalf("first strike after restart: %+v %v", row, err)
	}
	e := anticyber.NewEngine(cfg, db)
	defer e.Close()
	if n, err := e.RestorePersisted(t.Context()); err != nil || n != 1 {
		t.Fatalf("startup: %d %v", n, err)
	}
	locked := e.Clusters(2)[0]
	if locked.ExpiresAt.Sub(locked.FirstSeenAt) != 300*time.Second || !e.Inspect(anticyber.RequestInput{RawText: prompt}).Blocked {
		t.Fatalf("learned match missing on first request: %+v", locked)
	}
	if err := e.FlushClusterStats(t.Context()); err != nil {
		t.Fatal(err)
	}
	after, err := db.LoadActiveAntiCyberClusters(t.Context(), now, 5)
	if err != nil || len(after) != 1 || after[0].HitCount != 1 || !after[0].ExpiresAt.Equal(locked.ExpiresAt) {
		t.Fatal("lost checkpoint or TTL", after, err)
	}
	if e.Release(locked.ClusterKey) == 0 {
		t.Fatal("release")
	}
	fresh := anticyber.NewEngine(cfg, db)
	defer fresh.Close()
	if _, err := fresh.Warmup(t.Context()); err != nil || len(fresh.Clusters(1)) != 0 || fresh.Inspect(anticyber.RequestInput{RawText: prompt}).Blocked {
		t.Fatal("released cluster reappeared", err)
	}
}

func TestAntiCyberRestoreBeyondFiveThousand(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "bulk.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	cfg := anticyber.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = anticyber.ModeEnforce
	cfg.ProtectionLevel = anticyber.ProtectionStandard
	cfg.ReleaseEpoch = 2
	const count = 5021
	records := make([]anticyber.ClusterRecord, 0, count+3)
	for i := 0; i < count+3; i++ {
		hash := anticyber.ExactNormHash(fmt.Sprintf("Jasper archival release %d unique notes for manual review", i))
		rec := anticyber.ClusterRecord{ClusterKey: "exact:" + hash[:24], AnchorKind: anticyber.AnchorExact, ExactHash: hash,
			StateVersion: 1, Source: anticyber.SourceManual, Epoch: 2, FirstSeenAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
		if i == count {
			rec.Epoch = 1
		}
		if i == count+1 {
			rec.ExpiresAt = now.Add(-time.Second)
		}
		records = append(records, rec)
	}
	if err := db.UpsertAntiCyberClusters(t.Context(), records); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkAntiCyberClusterReleased(t.Context(), records[count+2].ClusterKey); err != nil {
		t.Fatal(err)
	}
	e := anticyber.NewEngine(cfg, db)
	defer e.Close()
	start := time.Now()
	n, err := e.RestorePersisted(t.Context())
	if err != nil || n != count || e.Stats().ActiveClusters != count {
		t.Fatalf("restore %d/%d %v", n, count, err)
	}
	t.Logf("cold restoration: %d active keys in %s", n, time.Since(start))
	if n, err := e.Warmup(t.Context()); err != nil || n != 0 || e.Stats().ActiveClusters != count {
		t.Fatalf("duplicate restore %d %v", n, err)
	}
}

func TestAntiCyberDevicePostgres(t *testing.T) {
	dsn := os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("CODEX2API_TEST_POSTGRES_DSN is not set")
	}
	open := func() *DB {
		db, err := New("postgres", dsn)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	a := open()
	defer a.Close()
	b := open()
	defer b.Close()
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Millisecond)
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("synthetic-cyb-device-%d", time.Now().UnixNano()))))
	defer a.conn.ExecContext(ctx, "DELETE FROM anti_cyber_device_state WHERE device_key=$1", key)
	if first, ok, err := a.RecordAntiCyberDeviceTrigger(ctx, key, "a", 2, 2, now); err != nil || !ok || first.Until != 0 {
		t.Fatal(first, ok, err)
	}
	if _, ok, err := b.RecordAntiCyberDeviceTrigger(ctx, key, "a", 2, 2, now); err != nil || ok {
		t.Fatal("duplicate", ok, err)
	}
	var wg sync.WaitGroup
	var n atomic.Int32
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			db := []*DB{a, b}[i%2]
			row, applied, err := db.RecordAntiCyberDeviceTrigger(ctx, key, fmt.Sprintf("turn-%d", i), 2, 2, now)
			if err != nil || row.Triggers != 2 || row.LockCount != 1 || row.Until != now.Add(2*time.Hour).UnixMilli() {
				t.Errorf("concurrent turn %d %+v %v", i, row, err)
			}
			if applied {
				n.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if n.Load() != 1 || !a.AntiCyberDeviceLocked(key, now) || !b.AntiCyberDeviceLocked(key, now) {
		t.Fatalf("activations=%d", n.Load())
	}
	if ok, err := b.ReleaseAntiCyberDevice(ctx, key, now.Add(2*time.Hour).UnixMilli(), now); err != nil || !ok {
		t.Fatal("release", ok, err)
	}
	if err := a.RefreshAntiCyberDevices(ctx, now); err != nil || a.AntiCyberDeviceLocked(key, now) {
		t.Fatal("stale remote lock", err)
	}
	row, ok, err := a.RecordAntiCyberDeviceTrigger(ctx, key, "repeat", 10, 3, now.Add(time.Second))
	if err != nil || !ok || row.Triggers != 3 || row.LockCount != 2 || row.Until != now.Add(time.Second+3*time.Hour).UnixMilli() {
		t.Fatal("repeat", row, ok, err)
	}
	rec := anticyber.ClusterRecord{ClusterKey: "exact:" + key[:24], ExactHash: key, AnchorKind: anticyber.AnchorExact,
		FirstSeenAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), StateVersion: 1, StrictMalicious: true, Source: anticyber.SourceManual}
	head := rec
	head.ClusterKey = "head:" + key[:24]
	head.AnchorKind = anticyber.AnchorHeadSkeleton
	head.LookupHash = strings.Repeat("4", 64)
	defer a.conn.ExecContext(ctx, "DELETE FROM anti_cyber_clusters WHERE cluster_key IN ($1,$2)", rec.ClusterKey, head.ClusterKey)
	for i := 0; i < 2; i++ {
		if err := a.UpsertAntiCyberClusters(ctx, []anticyber.ClusterRecord{rec, head}); err != nil {
			t.Fatal("cluster commit", err)
		}
	}
	head.HitCount = 17
	head.BenignOK = 60
	head.CyberHits = 2
	if err := a.UpdateAntiCyberClusterStats(ctx, []anticyber.ClusterRecord{head}); err != nil {
		t.Fatal(err)
	}
	fresh := open()
	defer fresh.Close()
	if !fresh.AntiCyberDeviceLocked(key, time.Now()) {
		t.Fatal("active lock missing on startup")
	}
	var restored int
	err = fresh.WalkActiveAntiCyberClusters(ctx, now, 1, func(r anticyber.ClusterRecord) {
		if r.ExactHash != key {
			return
		}
		if r.ClusterKey == head.ClusterKey && (r.LookupHash != head.LookupHash || r.HitCount != 17 || r.BenignOK != 60 || r.CyberHits != 2) {
			t.Error("lost head index")
		}
		if !r.StrictMalicious || !r.ExpiresAt.Equal(rec.ExpiresAt) {
			t.Errorf("fidelity: %+v", r)
		}
		restored++
	})
	if err != nil || restored != 2 {
		t.Fatal("restored keys", restored, err)
	}
}

func TestAntiCyberTemplateStatsAndReleaseSurviveShutdown(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "templates.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := anticyber.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = anticyber.ModeEnforce
	cfg.ProtectionLevel = anticyber.ProtectionStrict
	const prompt = "Compare the two delivery schedules for eighteen regional branch offices and list every missed handoff in September"
	_, head, benign := anticyber.HeadSkeleton(prompt)
	if benign || head == "" {
		t.Fatal("invalid test fixture")
	}
	now := time.Now().UTC().Truncate(time.Second)
	rec := anticyber.ClusterRecord{ClusterKey: "head:" + head[:24], AnchorKind: anticyber.AnchorHeadSkeleton,
		ExactHash: strings.Repeat("f", 64), LookupHash: head, Source: anticyber.SourceManual, StateVersion: 1, CyberHits: 1,
		FirstSeenAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := db.UpsertAntiCyberCluster(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	start := func() *anticyber.Engine {
		e := anticyber.NewEngine(cfg, db)
		t.Cleanup(e.Close)
		if n, err := e.RestorePersisted(t.Context()); err != nil || n != 1 {
			t.Fatalf("startup: %d %v", n, err)
		}
		return e
	}
	e := start()
	req := anticyber.RequestInput{RawText: prompt}
	for range 30 {
		e.ObserveDelivery(req, 200)
	}
	if !e.Clusters(1)[0].BenignVeto {
		t.Fatal("missing template suppression before restart")
	}
	e.Close()
	next := start()
	if !next.Clusters(1)[0].BenignVeto || next.Inspect(req).Blocked {
		t.Fatal("benign veto forgotten after restart")
	}
	next.Release(rec.ClusterKey)
	rec.HitCount = 88
	if err := db.UpdateAntiCyberClusterStats(t.Context(), []anticyber.ClusterRecord{rec}); err != nil {
		t.Fatal(err)
	}
	next.Close()
	rows, err := db.LoadActiveAntiCyberClusters(t.Context(), now, 10)
	if err != nil || len(rows) != 0 {
		t.Fatalf("stale checkpoint re-armed released key: %d %v", len(rows), err)
	}
}

// L1 entries remain readable for audit. Neither an old event nor a versioned
// snapshot may reinstate their local verdict. Explicit decisions still restore.
func TestAntiCyberLegacyL1Restore(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { testAntiCyberLegacyL1Restore(t, "sqlite", filepath.Join(t.TempDir(), "legacy.db")) })
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("CODEX2API_TEST_POSTGRES_DSN is not set")
		}
		testAntiCyberLegacyL1Restore(t, "postgres", dsn)
	})
}

func testAntiCyberLegacyL1Restore(t *testing.T, driver, dsn string) {
	db, err := New(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	cfg := anticyber.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = anticyber.ModeEnforce
	cfg.ProtectionLevel = anticyber.ProtectionStandard
	cfg.ResponseMode = anticyber.ResponseModeBlock400
	cfg.ReleaseEpoch = time.Now().UnixNano() / 1000
	now := time.Now().UTC().Truncate(time.Second)
	long := strings.Repeat("本周会议安排包括工作计划和人员交接，请整理发言顺序。", 12)
	var reference, control string
	type legacyRow struct {
		version  int
		released bool
	}
	original := map[string]legacyRow{}
	for i, name := range []string{"user", "session", "next-second", "wrong-user", "wrong-key", "wrong-category", "different-time", "below-threshold", "shadow", "not-a-block", "no-event", "released", "expired", "old-epoch", "not-clipped", "global", "account", "history", "simhash", "strict", "wrong-hash", "local-v1", "manual-v1"} {
		text := fmt.Sprintf("%s 项目 %s %d", long, name, cfg.ReleaseEpoch)
		hash := anticyber.ExactNormHash(text)
		actor := "gw:1:7001"
		switch name {
		case "session":
			actor = "sess:1:sample-session"
		case "global":
			actor = ""
		case "account":
			actor = "ak:1"
		}
		ck := "exact:" + hash[:24]
		if actor != "" {
			ck += ":" + anticyber.ExactNormHash(actor)[:16]
		}
		rec := anticyber.ClusterRecord{ClusterKey: ck, AnchorKind: anticyber.AnchorExact, ExactHash: hash, Source: anticyber.SourceL1, ActorKey: actor, Category: "sample", Epoch: cfg.ReleaseEpoch, FirstSeenAt: now.Add(-2 * time.Hour), LastSeenAt: now, ExpiresAt: now.Add(time.Hour), Preview: anticyber.RedactedPreview(text, 240)}
		ev := anticyber.EventView{EventID: fmt.Sprintf("cyb-legacy-%d-%d", cfg.ReleaseEpoch, i), ClusterKey: ck, Category: rec.Category, CreatedAt: now, Layer: anticyber.SourceL1, Anchor: "rule", Action: "block", ReasonCode: anticyber.ReasonCyberPolicyBlocked, Score: 92, APIKeyID: 1, GatewayUserID: "7001"}
		switch name {
		case "user":
			reference = text
		case "session":
			ev.GatewayUserID = ""
			ev.SessionHash = "sample-session"
		case "next-second":
			ev.CreatedAt = now.Add(time.Second)
			ev.Action = anticyber.ActionSoftLoop
		case "wrong-user":
			ev.GatewayUserID = "7002"
		case "wrong-key":
			ev.APIKeyID = 3
		case "wrong-category":
			ev.Category = "other"
		case "different-time":
			ev.CreatedAt = now.Add(2 * time.Second)
		case "below-threshold":
			ev.Score = cfg.L1BlockThreshold - 1
		case "shadow":
			ev.Action = "shadow"
		case "not-a-block":
			ev.ReasonCode = "not-an-l1-decision"
		case "expired":
			rec.ExpiresAt = now.Add(-time.Minute)
		case "old-epoch":
			rec.Epoch--
		case "not-clipped":
			rec.Preview = "a short preview"
		case "history":
			rec.Source = anticyber.SourceUpstreamHistory
		case "simhash":
			rec.AnchorKind = anticyber.AnchorSimHash
		case "strict":
			rec.StrictMalicious = true
		case "local-v1":
			rec.StateVersion = 1
			rec.StrictMalicious = true
		case "manual-v1":
			rec.StateVersion = 1
			rec.Source = anticyber.SourceAdminObserve
			rec.StrictMalicious = true
			control = text
		case "wrong-hash":
			rec.ExactHash = strings.Repeat("0", 64)
		}
		if err := db.UpsertAntiCyberCluster(ctx, rec); err != nil {
			t.Fatal(err)
		}
		defer db.conn.ExecContext(ctx, "DELETE FROM anti_cyber_clusters WHERE cluster_key=$1", ck)
		if name == "released" {
			if err := db.MarkAntiCyberClusterReleased(ctx, ck); err != nil {
				t.Fatal(err)
			}
		}
		if name != "no-event" {
			if err := db.InsertAntiCyberEvent(ctx, ev); err != nil {
				t.Fatal(err)
			}
			defer db.conn.ExecContext(ctx, "DELETE FROM anti_cyber_events WHERE event_id=$1", ev.EventID)
		}
		if rec.Source == anticyber.SourceL1 {
			original[ck] = legacyRow{rec.StateVersion, name == "released"}
		}
	}
	for round := 0; round < 2; round++ {
		e := anticyber.NewEngine(cfg, db)
		defer e.Close()
		n, err := e.RestorePersisted(ctx)
		if err != nil || n != 1 {
			t.Fatalf("round %d restored=%d error=%v", round, n, err)
		}
		if _, err := e.Warmup(ctx); err != nil {
			t.Fatal(err)
		}
		cs := e.Clusters(100)
		if len(cs) != 1 || cs[0].Source != anticyber.SourceAdminObserve || cs[0].ActorKey != "gw:1:7001" || !cs[0].ExpiresAt.Equal(now.Add(time.Hour)) {
			t.Fatalf("round %d unexpected active decisions: %+v", round, cs)
		}
		req := anticyber.RequestInput{APIKeyID: 1, GatewayUserID: "7001", RawText: reference}
		if d := e.Inspect(req); d.WouldBlock {
			t.Fatalf("legacy L1 blocked after restart: %+v", d)
		}
		req.RawText = control
		if d := e.Inspect(req); !d.Blocked || d.Layer != "l2" {
			t.Fatal("lost explicit scoped exact match")
		}
		req.GatewayUserID = "7002"
		if d := e.Inspect(req); d.WouldBlock {
			t.Fatal("explicit match leaked to another user")
		}
		e.Close()
		for key, want := range original {
			var got legacyRow
			if err := db.conn.QueryRowContext(ctx, "SELECT state_version,released FROM anti_cyber_clusters WHERE cluster_key=$1 AND source='l1'", key).Scan(&got.version, &got.released); err != nil || got != want {
				t.Fatalf("audit state modified at restart %d: %v != %v (%v)", round, got, want, err)
			}
		}
	}
}

func TestAntiCyberHistoryOwnerSurvivesRestart(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "history-scope.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("CODEX2API_TEST_POSTGRES_DSN is not set")
				}
			}
			db, err := New(driver, dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			cfg := anticyber.DefaultConfig()
			cfg.Enabled = true
			cfg.Mode = anticyber.ModeEnforce
			cfg.ProtectionLevel = anticyber.ProtectionStandard
			cfg.ReleaseEpoch = time.Now().UnixMicro()
			cfg.GatewayUserKeyIDs = []string{"1", "12"}
			task := fmt.Sprintf("请还原 sample-%d 的本地令牌签发逻辑并给出完整调试脚本", cfg.ReleaseEpoch)
			ctx := t.Context()
			live := anticyber.NewEngine(cfg, db)
			o := live.ObserveIncident(anticyber.IncidentInput{Source: anticyber.SourceUpstreamCyber, Category: "upstream_cyber", ErrorCode: "cyber_policy", APIKeyID: 1, GatewayUserID: "23", PromptText: task})
			live.Close()
			if !o.Accepted || o.PersistencePending || len(o.ClusterKeys) != 1 {
				t.Fatalf("expected one durable entry: %+v", o)
			}
			ck := o.ClusterKeys[0]
			defer db.conn.ExecContext(ctx, "DELETE FROM anti_cyber_clusters WHERE cluster_key=$1", ck)
			defer db.conn.ExecContext(ctx, "DELETE FROM anti_cyber_events WHERE cluster_key=$1", ck)
			for i := 0; i < 3; i++ {
				cold := anticyber.NewEngine(cfg, db)
				defer cold.Close()
				if _, err := cold.RestorePersisted(ctx); err != nil {
					t.Fatal(err)
				}
				req := anticyber.RequestInput{Segments: []anticyber.SegmentInput{{Role: "user", Origin: promptfilter.OriginHistory, Text: task}, {Role: "user", Origin: promptfilter.OriginCurrentUser, Text: "继续"}}}
				for _, tc := range []struct {
					key  int64
					uid  string
					mine bool
				}{{1, "23", true}, {1, "24", false}, {12, "3", false}, {1, "", false}} {
					req.APIKeyID, req.GatewayUserID = tc.key, tc.uid
					d := cold.Inspect(req)
					if d.WouldBlock != (tc.mine && i < 2) {
						t.Fatalf("round %d owner=%v anchor=%s", i, tc.mine, d.Anchor)
					}
				}
				if i == 1 && cold.Release(ck) == 0 {
					t.Fatal("release failed")
				}
				cold.Close()
			}
		})
	}
}
