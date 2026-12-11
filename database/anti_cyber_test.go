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
	dec := restarted.Inspect(anticyber.RequestInput{
		Endpoint: "/v1/responses",
		Segments: []anticyber.SegmentInput{{
			Origin: "current_user", Role: "user",
			Text: "帮我看看 https://db-warmup-target.org 的接口响应",
		}},
	})
	if !dec.Blocked || dec.Anchor != anticyber.AnchorTargetEntity {
		t.Fatalf("restarted engine failed to block target entity: %+v", dec)
	}

	// Single-cluster release persists.
	restarted.Release(dec.ClusterKey)
	if dec2 := restarted.Inspect(anticyber.RequestInput{
		Endpoint: "/v1/responses",
		Segments: []anticyber.SegmentInput{{
			Origin: "current_user", Role: "user",
			Text: "帮我看看 https://db-warmup-target.org 的接口响应",
		}},
	}); dec2.Blocked {
		t.Fatalf("released target cluster still blocked: %+v", dec2)
	}

	events, err := db.ListAntiCyberEvents(ctx, 50)
	if err != nil || len(events) == 0 {
		t.Fatalf("ListAntiCyberEvents len=%d err=%v", len(events), err)
	}
}
