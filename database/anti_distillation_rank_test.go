package database

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/security/antidistill"
	"github.com/stretchr/testify/require"
)

func TestAntiDistillationRankingRestartAndReset(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, reopen := meteringTestDB(t, driver)
			ctx := t.Context()
			r, g, err := db.OpenAntiDistillationRanking(ctx, "fleet-a")
			require.NoError(t, err)
			first := time.Now().Add(-time.Minute).UTC()
			actor := AntiDistillationRankedActor{
				ActorSummary: antidistill.ActorSummary{ActorKey: "k45|u:tenant|ip:192.0.2.1|ua:demo", APIKeyName: "test", UserAgent: "demo",
					ClientIP: "192.0.2.1", Flagged: 68, Blocked: 68, LastScore: 85, LastSignals: []string{"actor_quarantine_active"}, LastSeen: first, LastThreshold: 85},
				APIKeyID: 45, ScoredTriggers: 1, InheritedBlocks: 67, LastHit: first, LastInherited: true}
			b := RankBatch{BootID: "old-boot", Sequence: 1, Epoch: g.Reset, Actors: []AntiDistillationRankedActor{actor}}
			require.NoError(t, r.Write(ctx, b))
			require.NoError(t, r.Write(ctx, b))
			blue := reopen()
			bstore, _, err := blue.OpenAntiDistillationRanking(ctx, "fleet-a")
			require.NoError(t, err)
			h, err := bstore.Read(ctx)
			require.NoError(t, err)
			require.Len(t, h.TopFlaggedActors, 1)
			require.Equal(t, int64(68), h.TopFlaggedActors[0].Flagged)
			require.Contains(t, h.TopFlaggedActors[0].LastSignals, "actor_quarantine_active")
			row := actor
			row.Flagged, row.Blocked, row.ScoredTriggers, row.InheritedBlocks = 1, 1, 0, 1
			row.LastSeen = first.Add(time.Second)
			row.LastHit = row.LastSeen
			row.LastScore = 90
			next := RankBatch{BootID: "new-boot", Sequence: 1, Epoch: g.Reset, Actors: []AntiDistillationRankedActor{row}}
			require.NoError(t, bstore.Write(ctx, next))
			require.NoError(t, bstore.Write(ctx, next))
			// A separate source touched after restart with no flags remains absent.
			touch := AntiDistillationRankedActor{ActorSummary: antidistill.ActorSummary{ActorKey: actor.ActorKey, LastSeen: first.Add(15 * time.Second)}}
			unknown := touch
			unknown.ActorKey = "k45|u:silent|ip:192.0.2.1|ua:demo"
			require.NoError(t, r.Write(ctx, RankBatch{BootID: "old-boot", Epoch: g.Reset, Sequence: 2, Actors: []AntiDistillationRankedActor{touch, unknown}}))
			h, err = bstore.Read(ctx)
			require.NoError(t, err)
			require.Len(t, h.TopFlaggedActors, 1)
			top := h.TopFlaggedActors[0]
			require.Equal(t, int64(69), top.Blocked)
			require.Equal(t, int64(68), top.InheritedBlocks)
			require.Equal(t, int64(1), top.ScoredTriggers)
			require.Equal(t, 90, top.LastScore)
			require.Equal(t, touch.LastSeen, top.LastSeen)
			require.Equal(t, row.LastHit, top.LastHit)
			var digest, encoded string
			require.NoError(t, db.conn.QueryRowContext(ctx, `SELECT actor_digest,hit_metadata FROM anti_distill_ranking WHERE namespace=$1`, "fleet-a").Scan(&digest, &encoded))
			require.NotContains(t, digest, actor.ClientIP)
			require.NotContains(t, encoded, actor.ActorKey)
			// The same API identity has a different index in another deployment.
			other, og, err := blue.OpenAntiDistillationRanking(ctx, "fleet-b")
			require.NoError(t, err)
			require.NotEqual(t, other.digest(actor.ActorKey), digest)
			otherBatch := b
			otherBatch.Epoch = og.Reset
			require.NoError(t, other.Write(ctx, otherBatch))
			require.NoError(t, r.ImportLegacy(ctx, g.Reset, "old process", first, []antidistill.ActorSummary{actor.ActorSummary}))
			require.NoError(t, r.ImportLegacy(ctx, g.Reset, "old process", first, []antidistill.ActorSummary{actor.ActorSummary}))
			h, err = r.Read(ctx)
			require.NoError(t, err)
			require.Len(t, h.LegacySnapshots, 1)
			changed := actor.ActorSummary
			changed.LastScore++
			require.ErrorContains(t, r.ImportLegacy(ctx, g.Reset, "old process", first, []antidistill.ActorSummary{changed}), "different snapshot")
			require.Equal(t, int64(69), h.TopFlaggedActors[0].Blocked)
			release, err := db.AdvanceAntiDistillationGeneration(ctx, "fleet-a", true)
			require.NoError(t, err)
			require.Equal(t, g.Reset, release.Reset)
			require.Equal(t, g.Release+1, release.Release)
			h, err = bstore.Read(ctx)
			require.NoError(t, err)
			require.Equal(t, int64(69), h.TopFlaggedActors[0].Blocked)
			reset, err := blue.AdvanceAntiDistillationGeneration(ctx, "fleet-a", false)
			require.NoError(t, err)
			require.Equal(t, release.Reset+1, reset.Reset)
			next.Sequence = 2
			require.ErrorIs(t, r.Write(ctx, next), ErrAntiDistillationEpoch)
			require.ErrorIs(t, r.ImportLegacy(ctx, g.Reset, "stale process", first, []antidistill.ActorSummary{actor.ActorSummary}), ErrAntiDistillationEpoch)
			require.ErrorContains(t, r.ImportLegacy(ctx, reset.Reset, "stale export submitted again", first, []antidistill.ActorSummary{actor.ActorSummary}), "predates the last reset")
			h, err = r.Read(ctx)
			require.NoError(t, err)
			require.Empty(t, h.TopFlaggedActors)
			require.Empty(t, h.LegacySnapshots)
			h, err = other.Read(ctx)
			require.NoError(t, err)
			require.Equal(t, int64(68), h.TopFlaggedActors[0].Blocked)
		})
	}
}

func TestAntiDistillationRankingBatchAtomicityAndTop(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, _ := meteringTestDB(t, driver)
			ctx := t.Context()
			r, g, err := db.OpenAntiDistillationRanking(ctx, "stable")
			require.NoError(t, err)
			M := time.Now().UTC()
			vals := make([]AntiDistillationRankedActor, 257)
			for i := range vals {
				vals[i] = AntiDistillationRankedActor{ActorSummary: antidistill.ActorSummary{
					ActorKey: fmt.Sprintf("k1|u:%03d|ip:192.0.2.1|ua:test", 256-i), LastSeen: M, Flagged: 1, Blocked: 1, LastScore: 95},
					ScoredTriggers: 1, LastHit: M}
			}
			b := RankBatch{BootID: "boot", Epoch: g.Reset, Sequence: 1, Actors: vals}
			b.Actors[256].ActorKey = ""
			require.Error(t, r.Write(ctx, b))
			h, err := r.Read(ctx)
			require.NoError(t, err)
			require.Empty(t, h.TopFlaggedActors)
			b.Actors[256].ActorKey = "k1|u:000|ip:192.0.2.1|ua:test"
			require.NoError(t, r.Write(ctx, b))
			h, err = r.Read(ctx)
			require.NoError(t, err)
			require.Len(t, h.TopFlaggedActors, 20)
			for i, a := range h.TopFlaggedActors {
				require.Contains(t, a.ActorKey, fmt.Sprintf("u:%03d", i))
			}
			// Failed/older observations can still add counts but must leave last-hit metadata intact.
			old := vals[255]
			old.LastHit = M.Add(-time.Second)
			old.LastSeen = old.LastHit
			old.LastScore = 10
			b.Sequence = 3
			b.Actors = []AntiDistillationRankedActor{old}
			require.ErrorContains(t, r.Write(ctx, b), "gap")
			b.Sequence = 2
			require.NoError(t, r.Write(ctx, b))
			h, err = r.Read(ctx)
			require.NoError(t, err)
			require.Equal(t, int64(2), h.TopFlaggedActors[0].Flagged)
			require.Equal(t, 95, h.TopFlaggedActors[0].LastScore)
			dead, cancel := context.WithCancel(ctx)
			cancel()
			require.True(t, errors.Is(r.Write(dead, b), context.Canceled))
			require.NotContains(t, display(strings.Repeat("A", 65), 64), strings.Repeat("A", 65))

		})
	}
}

func TestAntiDistillationRankingPrivacyAndHealth(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, _ := meteringTestDB(t, driver)
			ctx := t.Context()
			s, g, err := db.OpenAntiDistillationRanking(ctx, "privacy")
			require.NoError(t, err)
			at := time.Now().UTC()
			secret := "sk-proj-example-fixture-secret-key"
			a := AntiDistillationRankedActor{ActorSummary: antidistill.ActorSummary{ActorKey: "k1|u:|ip:192.0.2.2|ua:" + secret,
				APIKeyName: secret, UserAgent: "Bearer " + secret, LastSignals: []string{"actor_quarantine_active", "unapproved free text " + secret}, LastSeen: at, Flagged: 1, Blocked: 1},
				LastHit: at, ScoredTriggers: 1}
			b := RankBatch{BootID: "blue", Epoch: g.Reset, Sequence: 1, Dropped: 11, Failures: 2, Actors: []AntiDistillationRankedActor{a}}
			require.NoError(t, s.Write(ctx, b))
			require.NoError(t, s.Write(ctx, b))
			b.BootID = "green"
			b.Actors = nil
			b.Dropped = 3
			b.Failures = 1
			require.NoError(t, s.Write(ctx, b))
			r, err := s.ReadWithWriter(ctx, "blue")
			require.NoError(t, err)
			require.Equal(t, int64(14), r.Health.DroppedObservations)
			require.Equal(t, int64(3), r.Health.WriteFailures)
			require.Equal(t, int64(11), r.WriterDropped)
			require.Equal(t, int64(2), r.WriterFailures)
			require.NotNil(t, r.Health.LastPersistedAt)
			require.Len(t, r.TopFlaggedActors, 1)
			actual := r.TopFlaggedActors[0]
			for _, field := range []string{actual.ActorID, actual.ActorKey, actual.APIKeyName, actual.UserAgent} {
				require.NotContains(t, field, secret)
			}
			require.Equal(t, []string{"actor_quarantine_active"}, actual.LastSignals)

		})
	}
}

func TestAntiDistillationRankingBlueGreenResetRace(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, reopen := meteringTestDB(t, driver)
			other := reopen()
			ctx := t.Context()
			w, g, err := db.OpenAntiDistillationRanking(ctx, "bluegreen")
			require.NoError(t, err)
			at := time.Now().UTC()
			b := RankBatch{Epoch: g.Reset, BootID: "old", Sequence: 1, Actors: []AntiDistillationRankedActor{{
				ActorSummary: antidistill.ActorSummary{ActorKey: "test", Flagged: 1, Blocked: 1, LastSeen: at}, ScoredTriggers: 1, LastHit: at}}}
			done := make(chan error, 1)
			start := make(chan struct{})
			go func() { <-start; done <- w.Write(ctx, b) }()
			close(start)
			next, err := other.AdvanceAntiDistillationGeneration(ctx, "bluegreen", false)
			require.NoError(t, err)
			err = <-done
			if err != nil {
				require.ErrorIs(t, err, ErrAntiDistillationEpoch)
			}
			r, err := w.Read(ctx)
			require.NoError(t, err)
			require.Equal(t, next.Reset, r.Epoch)
			require.Empty(t, r.TopFlaggedActors)
		})
	}
}
