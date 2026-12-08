package database

import (
	"bytes"
	"context"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/codex2api/security/antidistill"
	"github.com/stretchr/testify/require"
)

func TestRecoveryStoreFenceManifestAndGeneration(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, _ := meteringTestDB(t, driver)
			ctx := t.Context()
			s, err := db.OpenAntiDistillationRecovery(ctx, "warm-test")
			require.NoError(t, err)
			old, err := s.Claim(ctx, "first")
			require.NoError(t, err)
			_, err = s.Claim(ctx, "other")
			require.ErrorIs(t, err, ErrRecoveryFence)
			data := antidistill.NewEngine(antidistill.DefaultConfig()).SnapshotWarm(time.Now())
			data.Shards[1].Groups = []antidistill.WarmGroup{{Key: 1, UA: 9, Model: "fixture-private-display", Points: []antidistill.WarmPoint{{At: time.Now().UnixNano(), In: 100}}}}
			head, err := s.Checkpoint(ctx, "first", old.Head, "begin", &data)
			require.NoError(t, err)
			var first []byte
			read := func(ctx context.Context) []byte {
				var raw []byte
				require.NoError(t, db.conn.QueryRowContext(ctx, `SELECT payload FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane='source' AND part=1`, s.namespace).Scan(&raw))
				return raw
			}
			first = read(ctx)
			require.False(t, bytes.Contains(first, []byte("fixture-private-display")))
			prepared, err := s.Prepare(ctx, "second", 0)
			require.NoError(t, err)
			require.Equal(t, data.Shards[1], prepared.Image.Shards[1])
			require.False(t, prepared.Clean)
			_, err = s.Prepare(ctx, "third", 0)
			require.ErrorIs(t, err, ErrRecoveryFence)
			_, err = s.Promote(ctx, "second", prepared.Head)
			require.ErrorIs(t, err, ErrRecoveryHandoff)
			head, err = s.Checkpoint(ctx, "first", head, "source", &data)
			require.NoError(t, err)
			require.Equal(t, first, read(ctx), "unchanged shards reuse previous ciphertext")
			data.Shards[1].Groups[0].Points[0].Out = 10
			head, err = s.Checkpoint(ctx, "first", head, "seal", &data)
			require.NoError(t, err)
			require.NotEqual(t, first, read(ctx))
			promoted, err := s.Promote(ctx, "second", prepared.Head)
			require.NoError(t, err)
			retried, err := s.Promote(ctx, "second", prepared.Head)
			require.NoError(t, err)
			require.True(t, retried.Clean)
			require.Equal(t, promoted.Image.Shards[1], retried.Image.Shards[1])
			require.True(t, promoted.Clean)
			require.Equal(t, data.Shards[1], promoted.Image.Shards[1])
			_, err = s.Checkpoint(ctx, "first", head, "source", &data)
			require.ErrorIs(t, err, ErrRecoveryFence)
			_, err = db.AdvanceAntiDistillationGeneration(ctx, s.namespace, false)
			require.NoError(t, err)
			_, err = s.Checkpoint(ctx, "second", promoted.Head, "source", &data)
			require.ErrorIs(t, err, ErrAntiDistillationEpoch)
			fresh, err := s.Sync(ctx, "second", promoted.Head)
			require.NoError(t, err)
			require.Greater(t, fresh.Generation.Reset, promoted.Head.Generation.Reset)
			_, err = s.Checkpoint(ctx, "second", fresh, "seal", &data)
			require.NoError(t, err)
			_, err = db.conn.ExecContext(ctx, `DELETE FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane='source' AND part=2`, s.namespace)
			require.NoError(t, err)
			safe, err := s.Claim(ctx, "fourth")
			require.NoError(t, err)
			require.Nil(t, safe.Image)
			require.Equal(t, "corrupt", safe.Quality)
		})
	}
}
func TestRecoveryDirtyExpiredAbandonAndCancel(t *testing.T) {
	db, _ := meteringTestDB(t, "sqlite")
	ctx := t.Context()
	s, err := db.OpenAntiDistillationRecovery(ctx, "restart-fixture")
	require.NoError(t, err)
	a, err := s.Claim(ctx, "A")
	require.NoError(t, err)
	image := antidistill.NewEngine(antidistill.DefaultConfig()).SnapshotWarm(time.Now())
	h, err := s.Checkpoint(ctx, "A", a.Head, "begin", &image)
	require.NoError(t, err)
	b, err := s.Prepare(ctx, "B", 0)
	require.NoError(t, err)
	_, err = s.Abandon(ctx, "B", b.Head.Token)
	require.ErrorIs(t, err, ErrRecoveryHandoff)
	h, err = s.Cancel(ctx, "A", h.Token)
	require.NoError(t, err)
	_, err = s.Checkpoint(ctx, "B", b.Head, "standby", &image)
	require.ErrorIs(t, err, ErrRecoveryFence)
	h, err = s.Checkpoint(ctx, "A", h, "begin", &image)
	require.NoError(t, err)
	c, err := s.Prepare(ctx, "C", 0)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(ctx, `UPDATE anti_distill_recovery_control SET heartbeat_ns=0 WHERE namespace=$1`, s.namespace)
	require.NoError(t, err)
	h, err = s.Abandon(ctx, "C", c.Head.Token)
	require.NoError(t, err)
	require.Equal(t, "active", h.Phase)
	require.Equal(t, "C", h.Writer)
	_, err = db.conn.ExecContext(ctx, `UPDATE anti_distill_recovery_control SET heartbeat_ns=0 WHERE namespace=$1`, s.namespace)
	require.NoError(t, err)
	cold, err := s.Claim(ctx, "D")
	require.NoError(t, err)
	require.Equal(t, "dirty", cold.Quality)
	require.Nil(t, cold.Image)
}

func TestWarmConcurrentCheckpointFencesSamePosition(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, open := meteringTestDB(t, driver)
			other := open()
			ctx := t.Context()
			a, err := db.OpenAntiDistillationRecovery(ctx, "fence-fixture")
			require.NoError(t, err)
			b, err := other.OpenAntiDistillationRecovery(ctx, "fence-fixture")
			require.NoError(t, err)
			owner, err := a.Claim(ctx, "writer")
			require.NoError(t, err)
			snapshot := antidistill.NewEngine(antidistill.DefaultConfig()).SnapshotWarm(time.Now())
			start := make(chan struct{})
			result := make(chan error, 2)
			for _, store := range []*RecoveryStore{a, b} {
				go func(s *RecoveryStore) {
					<-start
					_, err := s.Checkpoint(ctx, "writer", owner.Head, "source", &snapshot)
					result <- err
				}(store)
			}
			close(start)
			var success, stale int
			for i := 0; i < 2; i++ {
				err := <-result
				if err == nil {
					success++
				} else {
					require.ErrorIs(t, err, ErrRecoveryFence)
					stale++
				}
			}
			require.Equal(t, 1, success)
			require.Equal(t, 1, stale)
		})
	}
}

func TestWarmDirtySnapshotIsNeverAnEnforcementReceipt(t *testing.T) {
	db, _ := meteringTestDB(t, "sqlite")
	ctx := t.Context()
	s, err := db.OpenAntiDistillationRecovery(ctx, "dirty-preview")
	require.NoError(t, err)
	owner, err := s.Claim(ctx, "A")
	require.NoError(t, err)
	image := antidistill.NewEngine(antidistill.DefaultConfig()).SnapshotWarm(time.Now())
	_, err = s.Checkpoint(ctx, "A", owner.Head, "source", &image)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(ctx, `UPDATE anti_distill_recovery_control SET heartbeat_ns=0 WHERE namespace=$1`, s.namespace)
	require.NoError(t, err)
	preview, err := s.Claim(ctx, "B")
	require.NoError(t, err)
	require.NotNil(t, preview.Image)
	require.Equal(t, "dirty_shadow", preview.Quality)
	require.False(t, preview.Clean)
	retry, err := s.Claim(ctx, "B")
	require.NoError(t, err)
	require.Equal(t, "dirty_shadow", retry.Quality)
	require.NotNil(t, retry.Image)
	require.False(t, retry.Clean)
}

func TestWarmExpiredReceiverDoesNotResurrectUnobservedTail(t *testing.T) {
	db, _ := meteringTestDB(t, "sqlite")
	ctx := t.Context()
	s, err := db.OpenAntiDistillationRecovery(ctx, "receiver-crash")
	require.NoError(t, err)
	old, err := s.Claim(ctx, "old")
	require.NoError(t, err)
	image := antidistill.NewEngine(antidistill.DefaultConfig()).SnapshotWarm(time.Now())
	h, err := s.Checkpoint(ctx, "old", old.Head, "begin", &image)
	require.NoError(t, err)
	_, err = s.Prepare(ctx, "lost", 0)
	require.NoError(t, err)
	_, err = s.Checkpoint(ctx, "old", h, "seal", &image)
	require.NoError(t, err)
	_, err = s.Prepare(ctx, "replacement", 0)
	require.ErrorIs(t, err, ErrRecoveryFence)
	_, err = db.conn.ExecContext(ctx, `UPDATE anti_distill_recovery_control SET receiver_heartbeat_ns=0 WHERE namespace=$1`, s.namespace)
	require.NoError(t, err)
	replacement, err := s.Prepare(ctx, "replacement", 0)
	require.NoError(t, err)
	require.False(t, replacement.Clean)
	result, err := s.Promote(ctx, "replacement", replacement.Head)
	require.NoError(t, err)
	require.False(t, result.Clean)
	require.Equal(t, "dirty_shadow", result.Quality)
}

// This report is opt-in. All rows are synthetic, and meteringTestDB creates
// a disposable database/schema. No service or production traffic is needed.
func TestWarmMeasuredCheckpointCosts(t *testing.T) {
	if os.Getenv("CODEX2API_WARM_MEASURE") != "1" {
		t.Skip("set CODEX2API_WARM_MEASURE=1 for local cost report")
	}
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, _ := meteringTestDB(t, driver)
			ctx := t.Context()
			s, err := db.OpenAntiDistillationRecovery(ctx, "warm-cost")
			require.NoError(t, err)
			res, err := s.Claim(ctx, "bench")
			require.NoError(t, err)
			h := res.Head
			image := antidistill.NewEngine(antidistill.DefaultConfig()).SnapshotWarm(time.Now())
			for id := int64(1); id <= 64; id++ {
				for u := 0; u < 6; u++ {
					g := antidistill.WarmGroup{Key: id, UA: uint64(u + 1)}
					if u >= 4 {
						g.UA = 0
						g.Axis = 1
						g.Context = 33
						g.ID[0] = byte(u - 3)
						g.Model = "test-model"
						g.Endpoint = "/v1/responses"
					}
					for n := 0; n < 32; n++ {
						point := antidistill.WarmPoint{At: image.Header.Captured - int64(time.Duration(31-n)*time.Second), In: uint32(1900 + n), Out: uint32(500 + n), Cached: uint32(n % 3 * 40), Reason: uint32(n), Receipt: antidistill.WarmReceipt{Boot: 123, Sequence: uint64(id*192 + int64(u*32+n+1))}, Flags: uint16(n % 3)}
						point.Middle = uint64(n + 1)
						point.Digest[0] = byte(n + 1)
						g.Points = append(g.Points, point)
					}
					image.Shards[id%16].Groups = append(image.Shards[id%16].Groups, g)
				}
			}
			for _, label := range []string{"full", "one_dirty_shard", "unchanged", "heartbeat"} {
				duration := make([]time.Duration, 0, 5)
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				for repeat := 0; repeat < 5; repeat++ {
					start := time.Now()
					op := "source"
					switch label {
					case "full":
						op = "begin"
					case "one_dirty_shard":
						image.Shards[3].Groups[0].Points[0].Out++
						image.Header.Watermark++
					}
					if label == "heartbeat" {
						h, err = s.Heartbeat(ctx, "bench", h, false)
					} else {
						h, err = s.Checkpoint(ctx, "bench", h, op, &image)
					}
					require.NoError(t, err)
					duration = append(duration, time.Since(start))
				}
				runtime.ReadMemStats(&after)
				slices.Sort(duration)
				var bytes int64
				require.NoError(t, db.conn.QueryRowContext(ctx, `SELECT COALESCE(SUM(LENGTH(payload)),0) FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane='source'`, s.namespace).Scan(&bytes))
				t.Logf("warm_cost backend=%s kind=%s keys=64 groups=384 outcomes=12288 repeats=5 median_ms=%.2f max_ms=%.2f go_alloc_bytes_per_write=%d encrypted_bytes=%d", driver, label, float64(duration[2])/float64(time.Millisecond), float64(duration[4])/float64(time.Millisecond), (after.TotalAlloc-before.TotalAlloc)/5, bytes)
			}
		})
	}
}

func TestWarmFreshStandbyProtectsExpiredSourceFromThirdClaim(t *testing.T) {
	db, _ := meteringTestDB(t, "sqlite")
	ctx := t.Context()
	s, err := db.OpenAntiDistillationRecovery(ctx, "double-lease")
	require.NoError(t, err)
	old, err := s.Claim(ctx, "A")
	require.NoError(t, err)
	image := antidistill.NewEngine(antidistill.DefaultConfig()).SnapshotWarm(time.Now())
	h, err := s.Checkpoint(ctx, "A", old.Head, "begin", &image)
	require.NoError(t, err)
	b, err := s.Prepare(ctx, "B", 0)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(ctx, `UPDATE anti_distill_recovery_control SET heartbeat_ns=0 WHERE namespace=$1`, s.namespace)
	require.NoError(t, err)
	_, err = s.Claim(ctx, "C")
	require.ErrorIs(t, err, ErrRecoveryFence)
	// The authorized receiver can still complete a clean handoff.
	_, err = s.Checkpoint(ctx, "A", h, "seal", &image)
	require.NoError(t, err)
	result, err := s.Promote(ctx, "B", b.Head)
	require.NoError(t, err)
	require.True(t, result.Clean)
}

func TestWarmCorruptPreloadAndCleanSourceRewrite(t *testing.T) {
	d, _ := meteringTestDB(t, "sqlite")
	ctx := t.Context()
	s, err := d.OpenAntiDistillationRecovery(ctx, "bad-prepared")
	require.NoError(t, err)
	a, err := s.Claim(ctx, "source")
	require.NoError(t, err)
	image := antidistill.NewEngine(antidistill.DefaultConfig()).SnapshotWarm(time.Now())
	h, err := s.Checkpoint(ctx, "source", a.Head, "begin", &image)
	require.NoError(t, err)
	_, err = d.conn.ExecContext(ctx, `UPDATE anti_distill_recovery_parts SET payload=$1 WHERE namespace=$2 AND lane='source' AND part=1`, []byte("malformed"), s.namespace)
	require.NoError(t, err)
	_, err = s.Prepare(ctx, "receiver", 0)
	require.ErrorIs(t, err, ErrRecoveryCorrupt)
	h, err = s.Checkpoint(ctx, "source", h, "begin", &image)
	require.NoError(t, err)
	b, err := s.Prepare(ctx, "receiver", 0)
	require.NoError(t, err)
	require.NotNil(t, b.Image)
	_, err = s.Checkpoint(ctx, "source", h, "seal", &image)
	require.NoError(t, err)
	_, err = d.conn.ExecContext(ctx, `DELETE FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane='source' AND part=3`, s.namespace)
	require.NoError(t, err)
	_, err = s.Promote(ctx, "receiver", b.Head)
	require.ErrorIs(t, err, ErrRecoveryCorrupt)
	cold, err := s.Abandon(ctx, "receiver", b.Head.Token)
	require.NoError(t, err)
	require.Equal(t, "receiver", cold.Writer)

}

func TestWarmMalformedOversizeIsRejectedBeforeBlobFetch(t *testing.T) {
	db, _ := meteringTestDB(t, "sqlite")
	ctx := t.Context()
	s, err := db.OpenAntiDistillationRecovery(ctx, "size-fixture")
	require.NoError(t, err)
	a, err := s.Claim(ctx, "A")
	require.NoError(t, err)
	image := antidistill.NewEngine(antidistill.DefaultConfig()).SnapshotWarm(time.Now())
	_, err = s.Checkpoint(ctx, "A", a.Head, "begin", &image)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(ctx, `UPDATE anti_distill_recovery_parts SET payload=zeroblob($1) WHERE namespace=$2 AND lane='source' AND part=1`, maxWarmPart+512, s.namespace)
	require.NoError(t, err)
	_, err = s.Prepare(ctx, "B", 0)
	require.ErrorIs(t, err, ErrRecoveryBudget)
	require.ErrorIs(t, err, ErrRecoveryCorrupt)
}
