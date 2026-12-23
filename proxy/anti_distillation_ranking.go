package proxy

import (
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/antidistill"
	"github.com/google/uuid"
)

const maxPendingRankingSources = 8192

var rankingRuntime atomic.Pointer[rankingCollector]
var rankingLifecycle sync.Mutex

func AntiDistillationNamespace() string {
	if s := strings.TrimSpace(os.Getenv("CODEX_ANTIDISTILL_NAMESPACE")); s != "" {
		return s
	}
	return "default"
}

type rankingFlush struct {
	sources int
	batch   database.RankBatch
	oldest  time.Time
}

type rankingCollector struct {
	db                                                  *database.DB
	namespace, boot                                     string
	store                                               *database.AntiDistillationRankingStore
	mu                                                  sync.Mutex
	generation                                          database.AntiDistillationGeneration
	hits, touches                                       map[string]database.AntiDistillationRankedActor
	oldest                                              time.Time
	inflight                                            *rankingFlush
	seq, dropped, failures, ackedDropped, ackedFailures int64
	cancel                                              context.CancelFunc
	done                                                chan struct{}
}

func StartAntiDistillationRanking(ctx context.Context, db *database.DB, namespace string) error {
	rankingLifecycle.Lock()
	defer rankingLifecycle.Unlock()
	if rankingRuntime.Load() != nil {
		return errors.New("anti-distillation ranking already started")
	}
	s, g, err := db.OpenAntiDistillationRanking(ctx, namespace)
	if err != nil {
		return err
	}
	workerCtx, cancel := context.WithCancel(context.Background())
	w := &rankingCollector{db: db, namespace: namespace, boot: uuid.NewString(), store: s, generation: g,
		hits: make(map[string]database.AntiDistillationRankedActor), touches: make(map[string]database.AntiDistillationRankedActor), cancel: cancel, done: make(chan struct{})}
	rankingRuntime.Store(w)
	setServingRankingObserver(w.observe)
	go w.run(workerCtx)
	return nil
}

func (w *rankingCollector) observe(info antidistill.RankingActivity) {
	a := info.Actor
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.oldest.IsZero() {
		w.oldest = time.Now()
	}
	key := a.ActorKey
	h, hasHit := w.hits[key]
	t, hasTouch := w.touches[key]
	if !hasHit && !hasTouch && len(w.hits)+len(w.touches) >= maxPendingRankingSources {
		// Prefer a new flag to an activity-only update. Track every lost
		// notification so operators can distinguish partial totals.
		if a.Flagged != 0 && len(w.touches) > 0 {
			for other := range w.touches {
				delete(w.touches, other)
				break
			}
			w.dropped++
		} else {
			w.dropped++
			return
		}
	}
	if a.Flagged == 0 {
		if hasHit {
			if a.LastSeen.After(h.LastSeen) {
				h.LastSeen = a.LastSeen
				w.hits[key] = h
			}
			return
		}
		if !hasTouch || a.LastSeen.After(t.LastSeen) {
			w.touches[key] = database.AntiDistillationRankedActor{ActorSummary: a}
		}
		return
	}
	latestActivity := h.LastSeen
	if t.LastSeen.After(latestActivity) {
		latestActivity = t.LastSeen
	}
	delete(w.touches, key)
	flagged, blocked := h.Flagged+a.Flagged, h.Blocked+a.Blocked
	if !hasHit || !a.LastSeen.Before(h.LastHit) {
		h.ActorSummary = a
		h.LastHit = a.LastSeen
		h.LastInherited = info.Inherited
		h.APIKeyID = info.APIKeyID
	}
	if info.Inherited {
		h.InheritedBlocks++
	} else {
		h.ScoredTriggers++
	}
	h.Flagged, h.Blocked = flagged, blocked
	if latestActivity.After(h.LastSeen) {
		h.LastSeen = latestActivity
	}
	w.hits[key] = h
}

func (w *rankingCollector) applyGeneration(g database.AntiDistillationGeneration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if g.Reset < w.generation.Reset {
		return
	}
	if g.Reset > w.generation.Reset {
		clear(w.hits)
		clear(w.touches)
		w.inflight = nil
		w.oldest = time.Time{}
		w.seq, w.dropped, w.failures, w.ackedDropped, w.ackedFailures = 0, 0, 0, 0, 0
	}
	if g.Release >= w.generation.Release {
		w.generation = g
	}
}

func ApplyAntiDistillationRankingGeneration(g database.AntiDistillationGeneration) {
	if w := rankingRuntime.Load(); w != nil {
		w.applyGeneration(g)
	}
}

func (w *rankingCollector) prepare() *rankingFlush {
	w.mu.Lock()
	if f := w.inflight; f != nil {
		w.mu.Unlock()
		return f
	}
	total := len(w.hits) + len(w.touches)
	if total == 0 && w.dropped == w.ackedDropped && w.failures == w.ackedFailures {
		w.mu.Unlock()
		return nil
	}
	f := &rankingFlush{oldest: w.oldest, sources: total, batch: database.RankBatch{
		Epoch: w.generation.Reset, BootID: w.boot, Sequence: w.seq + 1, Dropped: w.dropped, Failures: w.failures}}
	hits, touches := w.hits, w.touches
	w.hits = make(map[string]database.AntiDistillationRankedActor)
	w.touches = make(map[string]database.AntiDistillationRankedActor)
	w.inflight = f
	w.oldest = time.Time{}
	w.mu.Unlock()
	// Only the writer traverses frozen maps. Ingress does not wait for the
	// linear copy of a full batch; readers use f.sources, which is immutable.
	f.batch.Actors = make([]database.AntiDistillationRankedActor, 0, total)
	for _, a := range hits {
		f.batch.Actors = append(f.batch.Actors, a)
	}
	for _, a := range touches {
		f.batch.Actors = append(f.batch.Actors, a)
	}
	return f
}

func (w *rankingCollector) flush(ctx context.Context) (bool, error) {
	f := w.prepare()
	if f == nil {
		return false, nil
	}
	err := w.store.Write(ctx, f.batch)
	if errors.Is(err, database.ErrAntiDistillationEpoch) {
		current, readErr := w.db.AntiDistillationGeneration(ctx, w.namespace)
		if readErr != nil {
			return true, readErr
		}
		w.applyGeneration(current)
		return true, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.inflight != f {
		return true, nil
	}
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			w.failures++
		}
		return true, err
	}
	w.seq = f.batch.Sequence
	w.ackedDropped = f.batch.Dropped
	w.ackedFailures = f.batch.Failures
	w.inflight = nil
	return true, nil
}

func (w *rankingCollector) run(ctx context.Context) {
	defer close(w.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastGenerationCheck := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
			if time.Since(lastGenerationCheck) >= time.Second {
				if generation, err := w.db.AntiDistillationGeneration(attempt, w.namespace); err == nil {
					w.applyGeneration(generation)
					lastGenerationCheck = time.Now()
				}
			}
			_, err := w.flush(attempt)
			cancel()
			if err != nil && ctx.Err() == nil {
				w.mu.Lock()
				failures := w.failures
				w.mu.Unlock()
				if failures == 1 || failures%60 == 0 {
					log.Printf("anti-distillation ranking flush failed (failures=%d)", failures)
				}
			}
		}
	}
}

func CloseAntiDistillationRanking(ctx context.Context) error {
	rankingLifecycle.Lock()
	defer rankingLifecycle.Unlock()
	w := rankingRuntime.Load()
	if w == nil {
		return nil
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ctx = bounded
	}
	// Fence all observer invocations before stopping the timer; never abandon
	// the frozen batch on an ambiguous commit. A later Close can retry it.
	setServingRankingObserver(nil)
	w.cancel()
	select {
	case <-w.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	for {
		more, err := w.flush(ctx)
		if err != nil {
			select {
			case <-ctx.Done():
				return errors.Join(ctx.Err(), err)
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		if !more {
			break
		}
	}
	rankingRuntime.Store(nil)
	return nil
}

func AntiDistillationRanking(ctx context.Context) (database.AntiDistillationRanking, error) {
	w := rankingRuntime.Load()
	if w == nil {
		return database.AntiDistillationRanking{}, errors.New("anti-distillation ranking is unavailable")
	}
	r, err := w.store.ReadWithWriter(ctx, w.boot)
	if err != nil {
		return r, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if r.Epoch == w.generation.Reset {
		r.Health.PendingSources = len(w.hits) + len(w.touches)
		oldest := w.oldest
		if f := w.inflight; f != nil {
			r.Health.PendingSources += f.sources
			if oldest.IsZero() || f.oldest.Before(oldest) {
				oldest = f.oldest
			}
		}
		if !oldest.IsZero() {
			r.Health.OldestPendingAt = &oldest
		}
		r.Health.DroppedObservations += max(0, w.dropped-r.WriterDropped)
		r.Health.WriteFailures += max(0, w.failures-r.WriterFailures)
	}
	return r, nil
}

func ImportLegacyAntiDistillationRanking(ctx context.Context, source string, capturedAt time.Time, actors []antidistill.ActorSummary) error {
	w := rankingRuntime.Load()
	if w == nil {
		return errors.New("anti-distillation ranking unavailable")
	}
	w.mu.Lock()
	epoch := w.generation.Reset
	w.mu.Unlock()
	return w.store.ImportLegacy(ctx, epoch, source, capturedAt, actors)
}
