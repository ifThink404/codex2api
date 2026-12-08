package proxy

import (
	"context"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/antidistill"
	"github.com/stretchr/testify/require"
)

func TestAntiDistillationRankingCollectorLifecycle(t *testing.T) {
	h, _, _ := newModelQuotaTestHandler(t, 100, "http://127.0.0.1:1", false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cfg := antidistill.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = antidistill.ModeBlock
	old := CurrentAntiDistillationConfig()
	UpdateAntiDistillationConfig(cfg)
	defer UpdateAntiDistillationConfig(old)
	ResetAntiDistillationStats()
	t.Cleanup(ResetAntiDistillationStats)
	require.NoError(t, StartAntiDistillationRanking(ctx, h.db, "rank-fixture"))
	t.Cleanup(func() { _ = CloseAntiDistillationRanking(context.Background()) })
	eng := servingEvidenceEngine()
	start := time.Now().UTC()
	in := antidistill.RequestInput{APIKeyID: 7, APIKeyName: "fixture", ClientIP: "192.0.2.7",
		UserAgent: "e1a-minimal-footprint/1.0", Model: "example", Endpoint: "/v1/responses", MessageCount: 1, PromptText: "test fixture"}
	for i := 0; i < 68; i++ {
		in.Now = start.Add(time.Duration(i) * time.Millisecond)
		d, _ := eng.BeginTurn(in)
		require.True(t, d.Blocked)
		require.Equal(t, i > 0, d.Quarantined)
	}
	require.NoError(t, CloseAntiDistillationRanking(ctx))
	require.NoError(t, StartAntiDistillationRanking(ctx, h.db, "rank-fixture"))
	result, err := AntiDistillationRanking(ctx)
	require.NoError(t, err)
	require.Len(t, result.TopFlaggedActors, 1)
	a := result.TopFlaggedActors[0]
	require.Equal(t, int64(68), a.Flagged)
	require.Equal(t, int64(67), a.InheritedBlocks)
	require.Equal(t, int64(1), a.ScoredTriggers)
	require.Equal(t, in.Now, a.LastHit)
	// Releasing isolation preserves the baseline. After releasing, the next
	// matching event is a fresh trigger even for the same actor.
	g, err := h.db.AdvanceAntiDistillationGeneration(ctx, "rank-fixture", true)
	require.NoError(t, err)
	ApplyAntiDistillationRankingGeneration(g)
	ReleaseAntiDistillationQuarantines()
	in.Now = in.Now.Add(time.Second)
	d, _ := eng.BeginTurn(in)
	require.True(t, d.Blocked)
	require.False(t, d.Quarantined)
	require.NoError(t, CloseAntiDistillationRanking(ctx))
	require.NoError(t, StartAntiDistillationRanking(ctx, h.db, "rank-fixture"))
	result, err = AntiDistillationRanking(ctx)
	require.NoError(t, err)
	a = result.TopFlaggedActors[0]
	require.Equal(t, int64(69), a.Flagged)
	require.Equal(t, int64(2), a.ScoredTriggers)
	require.False(t, a.LastInherited)
	require.NoError(t, ImportLegacyAntiDistillationRanking(ctx, "old node", start, []antidistill.ActorSummary{a.ActorSummary}))
	result, err = AntiDistillationRanking(ctx)
	require.NoError(t, err)
	require.Len(t, result.LegacySnapshots, 1)
	// Buffered old-generation flags may not repopulate a reset table.
	in.Now = in.Now.Add(time.Second)
	eng.BeginTurn(in)
	g, err = h.db.AdvanceAntiDistillationGeneration(ctx, "rank-fixture", false)
	require.NoError(t, err)
	ApplyAntiDistillationRankingGeneration(g)
	ResetAntiDistillationStats()
	require.NoError(t, CloseAntiDistillationRanking(ctx))
	store, _, err := h.db.OpenAntiDistillationRanking(ctx, "rank-fixture")
	require.NoError(t, err)
	result, err = store.Read(ctx)
	require.NoError(t, err)
	require.Empty(t, result.TopFlaggedActors)
	require.Empty(t, result.LegacySnapshots)
}

func TestAntiDistillationRankingPrioritizesFlagsAtCapacity(t *testing.T) {
	w := &rankingCollector{hits: map[string]database.AntiDistillationRankedActor{}, touches: map[string]database.AntiDistillationRankedActor{}}
	at := time.Now().UTC()
	for i := 0; i < maxPendingRankingSources; i++ {
		key := string(rune(i + 256))
		w.observe(antidistill.RankingActivity{Actor: antidistill.ActorSummary{ActorKey: key, LastSeen: at}})
	}
	w.observe(antidistill.RankingActivity{Actor: antidistill.ActorSummary{ActorKey: "flagged", LastSeen: at, Flagged: 1, Blocked: 1}})
	require.Equal(t, int64(1), w.dropped)
	require.Len(t, w.hits, 1)
	require.Len(t, w.touches, maxPendingRankingSources-1)
}

func TestAntiDistillationRankingOnlyServingEvidenceEngineWrites(t *testing.T) {
	oldMode, oldCfg := AntiDistillationEvidenceMode(), CurrentAntiDistillationConfig()
	t.Cleanup(func() {
		setServingRankingObserver(nil)
		UpdateAntiDistillationConfig(oldCfg)
		_ = SetAntiDistillationEvidenceMode(oldMode)
		ResetAntiDistillationStats()
	})
	cfg := antidistill.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = antidistill.ModeBlock
	UpdateAntiDistillationConfig(cfg)
	ResetAntiDistillationStats()
	rec := &rankingCollector{hits: make(map[string]database.AntiDistillationRankedActor), touches: make(map[string]database.AntiDistillationRankedActor)}
	setServingRankingObserver(rec.observe)
	in := antidistill.RequestInput{APIKeyID: 8, UserAgent: "e1a-minimal-footprint/1.0", ClientIP: "192.0.2.8", MessageCount: 1, PromptText: "regression sample", Endpoint: "/v1/responses", Model: "example"}
	modes := []string{evidenceShadow, evidenceEnforce, evidenceLegacy, evidenceShadow}
	for i, mode := range modes {
		require.NoError(t, SetAntiDistillationEvidenceMode(mode))
		d, _ := pairedEvidence(in, false)
		require.True(t, d.Blocked)
		require.Equal(t, int64(i+1), rec.hits[d.ActorKey].Flagged, "candidate must never be counted in %s", mode)
	}
	setServingRankingObserver(nil)
	d, _ := pairedEvidence(in, false)
	require.Equal(t, int64(len(modes)), rec.hits[d.ActorKey].Flagged)
}

func BenchmarkAntiDistillationRankingObserve(b *testing.B) {
	w := &rankingCollector{hits: make(map[string]database.AntiDistillationRankedActor), touches: make(map[string]database.AntiDistillationRankedActor)}
	a := antidistill.RankingActivity{Actor: antidistill.ActorSummary{ActorKey: "k1|u:|ip:192.0.2.2|ua:fixture", LastSeen: time.Now(), Flagged: 1, Blocked: 1}}
	w.observe(a)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			w.observe(a)
		}
	})
}
