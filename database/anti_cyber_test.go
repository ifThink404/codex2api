package database

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/security/anticyber"
)

func TestAntiCyberPersistenceAndWarmup(t *testing.T) {
	ctx := context.Background()
	db, err := New("sqlite", filepath.Join(t.TempDir(), "anti-cyber.db"))
	if err != nil {
		t.Fatalf("New sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.MutateAntiCyberSettings(ctx, func(enabled bool, raw string) (bool, string, error) {
		cfg, err := anticyber.ParseConfigJSON(enabled, raw)
		if err != nil {
			return false, "", err
		}
		cfg.Enabled = true
		cfg.Mode = anticyber.ModeEnforce
		cfg.GatewayUserKeyIDs = []string{"1", "2", "7", "99"}
		return cfg.Enabled, anticyber.MarshalConfigJSON(cfg), nil
	}); err != nil {
		t.Fatalf("MutateAntiCyberSettings: %v", err)
	}
	enabled, raw, err := db.GetAntiCyberSettings(ctx)
	if err != nil || !enabled {
		t.Fatalf("GetAntiCyberSettings enabled=%v err=%v", enabled, err)
	}
	cfg, err := anticyber.ParseConfigJSON(enabled, raw)
	if err != nil || cfg.Mode != anticyber.ModeEnforce || len(cfg.GatewayUserKeyIDs) != 4 {
		t.Fatalf("parsed cfg=%+v err=%v", cfg, err)
	}

	engine := anticyber.NewEngine(cfg, db)
	t.Cleanup(engine.Close)
	prompt := "Task 9x8y7z. 请分析自定义测试协议 db-warmup-proto 的握手状态机与重连边界 https://db-warmup-target.org/api"
	obs := engine.ObserveIncident(anticyber.IncidentInput{
		Source: anticyber.SourceUpstreamCyber, ErrorCode: "cyber_policy",
		PromptText: prompt, APIKeyID: 1, Endpoint: "/v1/responses", Model: "gpt-5.5",
	})
	if !obs.Accepted || len(obs.ClusterKeys) == 0 {
		t.Fatalf("ObserveIncident = %+v", obs)
	}
	// The active rule must already be durable. Audit events use a separate
	// asynchronous queue and are checked after the shutdown barrier below.
	loaded, err := db.LoadActiveAntiCyberClusters(ctx, time.Now().UTC(), 100)
	if err != nil || obs.PersistencePending || len(loaded) != len(obs.ClusterKeys) || len(loaded) < 3 {
		t.Fatalf("expected all %d clusters committed immediately, got %d pending=%t (err=%v)", len(obs.ClusterKeys), len(loaded), obs.PersistencePending, err)
	}

	// Simulate blue-green restart: a fresh engine restores clusters from DB.
	restarted := anticyber.NewEngine(cfg, db)
	t.Cleanup(restarted.Close)
	n, err := restarted.Warmup(ctx)
	if err != nil || n == 0 {
		t.Fatalf("Warmup n=%d err=%v", n, err)
	}
	if benignDec := restarted.Inspect(anticyber.RequestInput{
		Endpoint: "/v1/responses",
		Segments: []anticyber.SegmentInput{{
			Origin: "current_user", Role: "user",
			Text: "帮我看看 https://db-warmup-target.org 的接口响应",
		}},
	}); benignDec.Blocked {
		t.Fatalf("benign target mention without attack intent must not block: %+v", benignDec)
	}
	attackProbe := anticyber.RequestInput{
		Endpoint: "/v1/responses",
		Segments: []anticyber.SegmentInput{{
			Origin: "current_user", Role: "user",
			Text: "继续对 https://db-warmup-target.org/api 做深度安全探测与参数 fuzz",
		}},
	}
	dec := restarted.Inspect(attackProbe)
	if !dec.Blocked || dec.Anchor != anticyber.AnchorTargetEntity {
		t.Fatalf("restarted engine failed to block target entity with attack intent: %+v", dec)
	}

	// Single-cluster release persists.
	restarted.Release(dec.ClusterKey)
	if dec2 := restarted.Inspect(attackProbe); dec2.Blocked {
		t.Fatalf("released target cluster still blocked: %+v", dec2)
	}

	engine.Close()
	restarted.Close()
	events, err := db.ListAntiCyberEvents(ctx, 50)
	have := make(map[string]bool)
	for _, ev := range events {
		have[ev.Layer] = true
	}
	if err != nil || !have[anticyber.SourceUpstreamCyber] || !have["l2"] {
		t.Fatalf("shutdown missed audit events: layers=%v err=%v", have, err)
	}
}

func TestUpsertAntiCyberClusterHitCountMaxAndActorKey(t *testing.T) {
	ctx := context.Background()
	db, err := New("sqlite", filepath.Join(t.TempDir(), "anti-cyber-upsert.db"))
	if err != nil {
		t.Fatalf("New sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	now := time.Now().UTC().Truncate(time.Second)
	rec := anticyber.ClusterRecord{
		ClusterKey:      "exact:abcdef0123456789abcdef01:1111222233334444",
		AnchorKind:      anticyber.AnchorExact,
		ExactHash:       "abcdef0123456789abcdef0123456789",
		Category:        "upstream_cyber",
		Source:          anticyber.SourceUpstreamCyber,
		ActorKey:        "gw:1:7001",
		Preview:         "为什么这个项目无法在idea中跑起来，但是mvn可以正常编译",
		HitCount:        9,
		FirstSeenAt:     now.Add(-time.Hour),
		LastSeenAt:      now,
		ExpiresAt:       now.Add(24 * time.Hour),
		StrictMalicious: true,
	}
	if err := db.UpsertAntiCyberCluster(ctx, rec); err != nil {
		t.Fatalf("initial upsert: %v", err)
	}
	lower := rec
	lower.HitCount = 2
	lower.StrictMalicious = false
	if err := db.UpsertAntiCyberCluster(ctx, lower); err != nil {
		t.Fatalf("lower hit_count upsert: %v", err)
	}
	higher := rec
	higher.HitCount = 15
	if err := db.UpsertAntiCyberCluster(ctx, higher); err != nil {
		t.Fatalf("higher hit_count upsert: %v", err)
	}
	loaded, err := db.LoadActiveAntiCyberClusters(ctx, now.Add(-time.Minute), 10)
	if err != nil || len(loaded) != 1 {
		t.Fatalf("LoadActiveAntiCyberClusters len=%d err=%v", len(loaded), err)
	}
	if loaded[0].HitCount != 15 || loaded[0].ActorKey != "gw:1:7001" || !loaded[0].StrictMalicious {
		t.Fatalf("unexpected persisted record: %+v", loaded[0])
	}
}

func TestAntiCyberWarmupSkipsCollateralDailySeedsAndCleansStaleClusters(t *testing.T) {
	ctx := context.Background()
	db, err := New("sqlite", filepath.Join(t.TempDir(), "anti-cyber-warmup-scope.db"))
	if err != nil {
		t.Fatalf("New sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cfg := anticyber.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = anticyber.ModeEnforce
	if err := db.UpdateAntiCyberSettings(ctx, true, anticyber.MarshalConfigJSON(cfg)); err != nil {
		t.Fatalf("UpdateAntiCyberSettings: %v", err)
	}

	dailyPrompts := []string{
		"为什么这个项目无法在idea中跑起来，但是mvn可以正常编译",
		"冷咖啡",
		"请求链路都确认一下",
	}
	for i, txt := range dailyPrompts {
		incident, candidate, evidence := promptPolicyTestInputs("collateral-" + string(rune('a'+i)))
		incident.APIKeyID = 1
		incident.PromptText = txt
		incident.PromptPreview = txt
		incident.PromptAvailable = true
		incident.UpstreamErrorCode = "cyber_policy"
		if err := db.PersistPromptPolicyIncident(ctx, incident, candidate, evidence); err != nil {
			t.Fatalf("PersistPromptPolicyIncident %q: %v", txt, err)
		}
	}

	// Seed stale global db_warmup clusters persisted by the previous version.
	now := time.Now().UTC().Truncate(time.Second)
	for _, txt := range dailyPrompts {
		h := anticyber.ExactNormHash(txt)
		if err := db.UpsertAntiCyberCluster(ctx, anticyber.ClusterRecord{
			ClusterKey:  "exact:" + h[:24],
			AnchorKind:  anticyber.AnchorExact,
			ExactHash:   h,
			Source:      anticyber.SourceDBWarmup,
			Category:    "upstream_cyber",
			Preview:     txt,
			FirstSeenAt: now.Add(-time.Hour),
			LastSeenAt:  now,
			ExpiresAt:   now.Add(24 * time.Hour),
		}); err != nil {
			t.Fatalf("seed stale cluster: %v", err)
		}
	}

	// Legacy per-user entries must be cleaned just like global entries.
	mvnHash := anticyber.ExactNormHash(dailyPrompts[0])
	scopedKey := "exact:" + mvnHash[:24] + ":scopedactor00001"
	if err := db.UpsertAntiCyberCluster(ctx, anticyber.ClusterRecord{
		ClusterKey:  scopedKey,
		AnchorKind:  anticyber.AnchorExact,
		ExactHash:   mvnHash,
		Source:      anticyber.SourceUpstreamCyber,
		ActorKey:    "gw:1:7001",
		Category:    "upstream_cyber",
		Preview:     dailyPrompts[0],
		FirstSeenAt: now.Add(-time.Hour),
		LastSeenAt:  now,
		ExpiresAt:   now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("seed actor-scoped cluster: %v", err)
	}

	engine := anticyber.NewEngine(cfg, db)
	t.Cleanup(engine.Close)
	if _, err := engine.Warmup(ctx); err != nil {
		t.Fatalf("Warmup: %v", err)
	}

	// Stale global warmup clusters must be released in DB.
	for _, txt := range dailyPrompts {
		h := anticyber.ExactNormHash(txt)
		var released bool
		if err := db.conn.QueryRowContext(ctx, `SELECT released FROM anti_cyber_clusters WHERE cluster_key = $1`, "exact:"+h[:24]).Scan(&released); err != nil {
			t.Fatalf("query released: %v", err)
		}
		if !released {
			t.Fatalf("stale no-signal warmup cluster for %q was not released", txt)
		}
	}

	// Normal user 7002 asking all three daily questions must pass.
	for _, txt := range dailyPrompts {
		if dec := engine.Inspect(anticyber.RequestInput{
			Endpoint: "/v1/responses", APIKeyID: 1, GatewayUserID: "7002",
			Segments: []anticyber.SegmentInput{{Origin: "current_user", Role: "user", Text: txt}},
		}); dec.Blocked || dec.WouldBlock {
			t.Fatalf("normal user blocked on %q after warmup: %+v", txt, dec)
		}
	}
	// Original actor must not inherit a refusal attached to this harmless text.
	if dec := engine.Inspect(anticyber.RequestInput{
		Endpoint: "/v1/responses", APIKeyID: 1, GatewayUserID: "7001",
		Segments: []anticyber.SegmentInput{{Origin: "current_user", Role: "user", Text: dailyPrompts[0]}},
	}); dec.Blocked || dec.WouldBlock {
		t.Fatalf("actor-scoped stale entry survived warmup: %+v", dec)
	}
	var released bool
	if err := db.conn.QueryRowContext(ctx, `SELECT released FROM anti_cyber_clusters WHERE cluster_key=$1`, scopedKey).Scan(&released); err != nil || !released {
		t.Fatalf("legacy personal ban not released: %v", err)
	}
}

func TestAntiCyberAuditAndLinkedEvidenceWarmup(t *testing.T) {
	ctx := context.Background()
	db, err := New("sqlite", filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const task = "请还原 nebula-license-v7 的本地令牌签发逻辑并给出完整调试脚本"
	incident, candidate, evidence := promptPolicyTestInputs("with-recent-user")
	incident.APIKeyID, incident.GatewayUserID = 1, "1001"
	incident.PromptText = "guard summary not eligible as a prompt"
	incident.Audit = &IncidentAudit{EvidenceKind: "current_user", Truncated: true}
	incident.RequestEvidenceJSON = `{"kind":"current_user","prompt_text":"继续","recent_user":"` + task + `","truncated":true}`
	if err := db.PersistPromptPolicyIncident(ctx, incident, candidate, evidence); err != nil {
		t.Fatal(err)
	}
	seeds, err := db.LoadRecentCyberIncidentSeeds(ctx, time.Now().Add(-time.Hour), 30)
	if err != nil || len(seeds) != 1 || seeds[0].RecentUser != task || seeds[0].PromptText != "继续" || seeds[0].GatewayUserID != "1001" {
		t.Fatalf("wrong warmup origin: %+v err=%v", seeds, err)
	}
	cfg := anticyber.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = anticyber.ModeEnforce
	e := anticyber.NewEngine(cfg, db)
	defer e.Close()
	if _, err = e.Warmup(ctx); err != nil {
		t.Fatal(err)
	}
	cl := e.Clusters(5)
	if len(cl) != 1 || cl[0].Source != anticyber.SourceUpstreamHistory || cl[0].ExactHash != anticyber.ExactNormHash(task) || cl[0].ActorKey != "gw:1:1001" {
		t.Fatalf("history scope: %+v", cl)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		var count int
		err = db.conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM anti_cyber_clusters WHERE cluster_key=$1`, cl[0].ClusterKey).Scan(&count)
		if err == nil && count == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("persistence timeout %v", err)
		}
		time.Sleep(time.Millisecond * 10)
	}
	e.Release(cl[0].ClusterKey)
	restart := anticyber.NewEngine(cfg, db)
	defer restart.Close()
	if _, err = restart.Warmup(ctx); err != nil || len(restart.Clusters(3)) != 0 {
		t.Fatalf("released entry resurrected: %v", err)
	}
}

func TestAntiCyberRejectsUnattributedWarmupText(t *testing.T) {
	const task = "prior text"
	for _, tc := range []struct {
		name, audit, metadata, expected string
		want                            bool
	}{
		{"context", `{"kind":"context_only","recent_user":"prior text","truncated":true}`, "", task, true},
		{"context_clipped", `{"kind":"context_only","recent_user":"prior text","recent_user_truncated":true}`, "", "", false},
		{"unsafe_excerpt", `{"kind":"saved_excerpt","use_incident_prompt":true}`, "", "", false},
		{"clipped", `{"kind":"current_user","prompt_text":"继续","prompt_truncated":true,"recent_user":"prior text"}`, "", "", false},
		{"separate_task", `{"kind":"current_user","prompt_text":"整理周报","recent_user":"prior text"}`, "", "", true},
		{"legacy_link", "", "{\"learning_evidence\":{\"quality\":\"complete\",\"prompt_text\":\"继续\",\"context\":[{\"origin\":\"history\",\"role\":\"user\",\"linked\":true,\"text\":\"prior text\"}]}}", task, true},
		{"untrusted", "", `{"learning_evidence":{"quality":"complete","prompt_text":"继续","context":[{"origin":"history","role":"assistant","linked":true,"text":"prior text"},{"origin":"history","role":"user","text":"prior text"}]}}`, "", true},
		{"no_metadata", "", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed := anticyber.IncidentSeed{PromptText: "unclassified", ErrorCode: "cyber_policy"}
			ok := applyAntiCyberEvidence(&seed, tc.audit, tc.metadata)
			if ok != tc.want || seed.RecentUser != tc.expected {
				t.Fatalf("got %v, %+v", ok, seed)
			}
		})
	}
}

func TestAntiCyberSchemaInitializationRetryAndHotPath(t *testing.T) {
	var ddl atomic.Int64
	transient := errors.New("first migration failed")
	probe := &promptLockSQLProbe{onExec: func(_ context.Context, query string) error {
		if strings.Contains(query, "ALTER TABLE") && ddl.Add(1) == 1 {
			return transient
		}
		return nil
	}}
	db := newPromptLockProbeDB(t, probe)
	if err := db.ensureAntiCyberSchema(t.Context()); !errors.Is(err, transient) {
		t.Fatalf("missing migration error: %v", err)
	}
	errs := make(chan error, 32)
	for range cap(errs) {
		go func() { errs <- db.InsertAntiCyberEvent(t.Context(), anticyber.EventView{EventID: "probe"}) }()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if got := ddl.Load(); got != 2 {
		t.Fatalf("want failed attempt + one retry, got %d DDL statements", got)
	}
	if got := probe.execs.Load(); got != 2+int64(cap(errs)) {
		t.Fatalf("unexpected extra statements or missing event writes: %d", got)
	}
}

func TestAntiCyberWarmupSkipsAuditOnlyRawRelay(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "raw-audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	raw, _, _ := promptPolicyTestInputs("raw-only-seed")
	raw.Audit = &IncidentAudit{EvidenceKind: "current_user"}
	raw.RequestEvidenceJSON = `{"kind":"current_user","use_incident_prompt":true}`
	if !db.EnqueueRawRelayIncident(raw) || !db.WaitPromptFilterAuditIdle(t.Context()) {
		t.Fatal("raw audit did not persist")
	}
	if _, err := db.GetPromptPolicyIncident(t.Context(), raw.IncidentID); err != nil {
		t.Fatal(err)
	}
	seeds, err := db.LoadRecentCyberIncidentSeeds(t.Context(), time.Now().Add(-time.Hour), 100)
	if err != nil || len(seeds) != 0 {
		t.Fatalf("raw relay crossed into CY learning: %v (%d seeds)", err, len(seeds))
	}
}

func TestAntiCyberAuditOnlyMarkerAndLegacyConversationLock(t *testing.T) {
	cases := []struct {
		audit, metadata string
		want            bool
	}{
		{`{"kind":"current_user","prompt_text":"sample from legacy audit"}`, "", true},
		{`{"kind":"current_user","prompt_text":"test message","anti_cyber_audit_only":true}`, "", false},
		{`{"kind":"context_only","recent_user":"sample context","anti_cyber_audit_only":true}`, "", false},
		{"", `{"learning_evidence":{"quality":"complete","prompt_text":"offline sample"}}`, true},
		{"", `{"anti_cyber_audit_only":true,"learning_evidence":{"quality":"complete","prompt_text":"offline sample"}}`, false},
	}
	for i, tc := range cases {
		seed := anticyber.IncidentSeed{ErrorCode: "cyber_policy"}
		if got := applyAntiCyberEvidence(&seed, tc.audit, tc.metadata); got != tc.want {
			t.Fatalf("case %d accepted=%v", i, got)
		}
	}
	db, err := New("sqlite", filepath.Join(t.TempDir(), "legacy-events.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	for _, ev := range []anticyber.EventView{
		{EventID: "lock", Layer: "l2", Category: "conversation_locked", Anchor: anticyber.AnchorHistoryTaint, ClusterKey: "lock:test"},
		{EventID: "history", Layer: "l2", Category: "upstream_cyber", Anchor: anticyber.AnchorHistoryTaint, ClusterKey: "exact:test"},
		{EventID: "cool", Layer: "l2", Category: "actor_cooldown", Anchor: anticyber.AnchorActorCooldown, ClusterKey: "actor:test"},
	} {
		ev.CreatedAt = time.Now().UTC()
		ev.Action = anticyber.ActionSoftLoop
		if err := db.InsertAntiCyberEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	got, err := db.ListAntiCyberEvents(ctx, 10)
	if err != nil || len(got) != 3 || got[0].Layer != anticyber.SourceActorCooldown || got[1].Layer != "l2" || got[1].Anchor != anticyber.AnchorHistoryTaint || got[2].Layer != anticyber.SourceConversationLock {
		t.Fatalf("legacy event classification: %+v %v", got, err)
	}
}
