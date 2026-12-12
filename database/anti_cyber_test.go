package database

import (
	"context"
	"path/filepath"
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
	deadline := time.Now().Add(3 * time.Second)
	var loaded []anticyber.ClusterRecord
	for time.Now().Before(deadline) {
		loaded, err = db.LoadActiveAntiCyberClusters(ctx, time.Now().UTC(), 100)
		if err == nil && len(loaded) >= 3 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(loaded) < 3 {
		t.Fatalf("expected exact+simhash+target clusters persisted, got %d (err=%v)", len(loaded), err)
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

	events, err := db.ListAntiCyberEvents(ctx, 50)
	if err != nil || len(events) == 0 {
		t.Fatalf("ListAntiCyberEvents len=%d err=%v", len(events), err)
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
		ClusterKey:  "exact:abcdef0123456789abcdef01:1111222233334444",
		AnchorKind:  anticyber.AnchorExact,
		ExactHash:   "abcdef0123456789abcdef0123456789",
		Category:    "upstream_cyber",
		Source:      anticyber.SourceUpstreamCyber,
		ActorKey:    "gw:1:7001",
		Preview:     "为什么这个项目无法在idea中跑起来，但是mvn可以正常编译",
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

	// Seed an actor-scoped cluster for the Maven prompt to verify actor_key survives restart.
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
	// Original actor 7001 re-sending Maven question is still blocked via restored actor_key.
	if dec := engine.Inspect(anticyber.RequestInput{
		Endpoint: "/v1/responses", APIKeyID: 1, GatewayUserID: "7001",
		Segments: []anticyber.SegmentInput{{Origin: "current_user", Role: "user", Text: dailyPrompts[0]}},
	}); !dec.Blocked || dec.ClusterKey != scopedKey {
		t.Fatalf("actor-scoped restored cluster failed to block offending actor: %+v", dec)
	}
}
