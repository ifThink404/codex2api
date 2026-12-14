package anticyber

import (
	"context"
	"log"
	"sync"
	"time"
)

// ClusterRecord is the persistence-neutral representation of a quarantined anchor.
type ClusterRecord struct {
	BenignOK     int64
	CyberHits    int64
	StateVersion int
	// Secondary lookup, interpreted by anchor kind. A head stores its
	// skeleton digest. A global exact entry may carry the digest of its
	// confirmed history owner. An empty legacy value grants no history match.
	LookupHash      string
	ClusterKey      string
	AnchorKind      string
	ExactHash       string
	SimHash         uint64
	ValidLen        int
	Category        string
	Source          string
	ActorKey        string
	Tag             string
	Preview         string
	HitCount        int64
	FirstSeenAt     time.Time
	LastSeenAt      time.Time
	ExpiresAt       time.Time
	Epoch           int64
	Sketch          [minSketchSize]uint64
	StrictMalicious bool
}

type IncidentSeed struct {
	RequestID  string
	RepeatOnly bool
	// One immutable set shared by a single bounded batch.
	ReleasedKeys   map[string]struct{}
	RecentUser     string
	GatewayUserID  string
	VerifiedUserID string
	PromptText     string
	ErrorCode      string
	APIKeyID       int64
	Endpoint       string
	Model          string
	SessionHash    string
	CreatedAt      time.Time
}

// Store persists anti-cyber settings, clusters and events. Implementations must
// be safe for concurrent use. Only new learning waits for a durable commit.
type Store interface {
	UpsertAntiCyberCluster(ctx context.Context, rec ClusterRecord) error
	InsertAntiCyberEvent(ctx context.Context, ev EventView) error
	LoadActiveAntiCyberClusters(ctx context.Context, since time.Time, limit int) ([]ClusterRecord, error)
	LoadRecentCyberIncidentSeeds(ctx context.Context, since time.Time, limit int) ([]IncidentSeed, error)
	MarkAntiCyberClusterReleased(ctx context.Context, clusterKey string) error
	MarkAllAntiCyberClustersReleased(ctx context.Context, epoch int64) error
}

type persistOp struct {
	index    *cyberShard
	snapshot *quarantineEntry
	kind     uint8 // 1=cluster, 2=event
	rec      ClusterRecord
	event    EventView
}

type asyncPersister struct {
	// A release must not race a snapshot awaiting commit. Ordinary lookups
	// never acquire this lock and no shard is held during database I/O.
	clusterWrites sync.RWMutex
	statsMu       sync.Mutex
	dirty         map[string]struct{}
	store         Store
	ch            chan persistOp
	history       chan *Engine
	once          sync.Once
	ctx           context.Context
	stop          context.CancelFunc
	wg            sync.WaitGroup
}

func newAsyncPersister(store Store) *asyncPersister {
	ctx, stop := context.WithCancel(context.Background())
	p := &asyncPersister{
		store:   store,
		ch:      make(chan persistOp, 4096),
		history: make(chan *Engine, 1),
		ctx:     ctx,
		stop:    stop,
	}
	p.wg.Add(3)
	go p.replayWorker()
	for i := 0; i < 2; i++ {
		go p.worker()
	}
	return p
}

func (p *asyncPersister) enqueue(op persistOp) {
	if p == nil || p.store == nil {
		return
	}
	select {
	case p.ch <- op:
	default:
	}
}

// StartWarmup is called during initialization before the engine is exposed.
// Shutdown cancels and joins this worker before the backing database closes.
func (e *Engine) StartWarmup() {
	p := e.persister
	if p == nil {
		return
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		ctx, cancel := context.WithTimeout(p.ctx, 15*time.Second)
		defer cancel()
		loaded, err := e.Warmup(ctx)
		if p.ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("[AntiCyber] warmup completed with warning loaded=%d err=%v", loaded, err)
		} else {
			log.Printf("[AntiCyber] warmup loaded=%d anchors", loaded)
		}
	}()
}

// Coalesce rapid changes and keep both storage workers available while a
// bounded replay runs, even when it generates new persistence operations.
func (p *asyncPersister) replayWorker() {
	defer p.wg.Done()
	for {
		select {
		case <-p.ctx.Done():
			return
		case engine := <-p.history:
			ctx, cancel := context.WithTimeout(p.ctx, 15*time.Second)
			err := engine.importRecentHistory(ctx)
			cancel()
			if err != nil && p.ctx.Err() == nil {
				log.Printf("[AntiCyber] incident replay failed: %v", err)
			}
		}
	}
}

const clusterStateVersion = 1

// The SQL store implements batched commits. In-memory stores and existing
// integrations may implement just the single-key method.
type clusterBatchWriter interface {
	UpsertAntiCyberClusters(context.Context, []ClusterRecord) error
}

func (entry *quarantineEntry) record() ClusterRecord {
	return ClusterRecord{
		StateVersion: clusterStateVersion, LookupHash: entry.lookupHash,
		ClusterKey: entry.clusterKey, AnchorKind: entry.anchorKind, ExactHash: entry.exactHash,
		SimHash: entry.sim, ValidLen: entry.validLen, Category: entry.category, Source: entry.source,
		ActorKey: entry.actorKey, Tag: entry.tag, Preview: entry.preview, HitCount: entry.hitCount,
		FirstSeenAt: time.Unix(entry.firstSeen, 0).UTC(), LastSeenAt: time.Unix(entry.lastSeen, 0).UTC(),
		ExpiresAt: time.Unix(entry.expiresAt, 0).UTC(), Epoch: entry.epoch, Sketch: entry.sketch,
		StrictMalicious: entry.strictMalicious,
	}
}

func (e *Engine) persistClusters(parent context.Context, keys []string) error {
	p := e.persister
	if p == nil || len(keys) == 0 {
		return nil
	}
	p.clusterWrites.Lock()
	defer p.clusterWrites.Unlock()
	entries := make([]*quarantineEntry, 0, len(keys))
	rows := make([]ClusterRecord, 0, len(keys))
	seen := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		sh := &e.shards[shardForKey("ck:", key)]
		sh.mu.Lock()
		if current := sh.clusters[key]; current != nil {
			entries = append(entries, current)
			rows = append(rows, current.record())
		}
		sh.mu.Unlock()
	}
	if len(rows) == 0 {
		return nil
	}
	for i := range rows {
		e.captureTemplateStats(&rows[i])
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	var err error
	if batch, ok := p.store.(clusterBatchWriter); ok {
		err = batch.UpsertAntiCyberClusters(ctx, rows)
	} else {
		for _, row := range rows {
			if err = p.store.UpsertAntiCyberCluster(ctx, row); err != nil {
				break
			}
		}
	}
	if err != nil {
		log.Printf("[AntiCyber] learning commit failed for %d keys, scheduling retry: %v", len(rows), err)
		for i, row := range rows {
			sh := &e.shards[shardForKey("ck:", row.ClusterKey)]
			p.enqueue(persistOp{kind: 1, index: sh, snapshot: entries[i], rec: row})
		}
	}
	return err
}

func (p *asyncPersister) persistCurrentCluster(ctx context.Context, op persistOp) error {
	p.clusterWrites.RLock()
	defer p.clusterWrites.RUnlock()
	op.index.mu.Lock()
	current := op.index.clusters[op.rec.ClusterKey] == op.snapshot
	op.index.mu.Unlock()
	if !current {
		return nil
	}
	return p.store.UpsertAntiCyberCluster(ctx, op.rec)
}

func (p *asyncPersister) write(ctx context.Context, op persistOp) {
	var err error
	switch op.kind {
	case 1:
		err = p.persistCurrentCluster(ctx, op)
	case 2:
		err = p.store.InsertAntiCyberEvent(ctx, op.event)
	}
	if err != nil {
		log.Printf("[AntiCyber] async persist kind=%d failed: %v", op.kind, err)
	}
}

func (p *asyncPersister) worker() {
	defer p.wg.Done()
	for {
		select {
		case <-p.ctx.Done():
			return
		case op := <-p.ch:
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			p.write(ctx, op)
			cancel()
		}
	}
}

func (p *asyncPersister) Close() {
	if p == nil {
		return
	}
	p.once.Do(func() {
		p.stop()
		p.wg.Wait()
		// New clusters already committed. Drain audit events and any
		// transient storage retries within a bounded shutdown budget.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for ctx.Err() == nil {
			select {
			case op := <-p.ch:
				p.write(ctx, op)
			default:
				return
			}
		}
		if len(p.ch) > 0 {
			log.Printf("[AntiCyber] shutdown timed out with %d pending writes", len(p.ch))
		}
	})
}

type clusterStatsWriter interface {
	UpdateAntiCyberClusterStats(context.Context, []ClusterRecord) error
}

func (e *Engine) captureTemplateStats(r *ClusterRecord) {
	if r.AnchorKind != AnchorHeadSkeleton || r.LookupHash == "" {
		return
	}
	sh := &e.shards[shardForKey("hs:", r.LookupHash)]
	sh.mu.Lock()
	if st := sh.skeletons[r.LookupHash]; st != nil {
		r.BenignOK = st.benignOK
		r.CyberHits = st.cyberHits
	}
	sh.mu.Unlock()
}

// Only active rules can mark a key. A thousand repeated hits on one key
// become a single update. No raw user content or new identity is collected.
func (e *Engine) markClusterStats(key string) {
	p := e.persister
	if p == nil {
		return
	}
	if _, ok := p.store.(clusterStatsWriter); !ok {
		return
	}
	p.statsMu.Lock()
	if p.dirty == nil {
		p.dirty = make(map[string]struct{})
	}
	p.dirty[key] = struct{}{}
	p.statsMu.Unlock()
}

func (e *Engine) FlushClusterStats(ctx context.Context) error {
	p := e.persister
	if p == nil {
		return nil
	}
	writer, ok := p.store.(clusterStatsWriter)
	if !ok {
		return nil
	}
	p.statsMu.Lock()
	dirty := p.dirty
	p.dirty = nil
	p.statsMu.Unlock()
	if len(dirty) == 0 {
		return nil
	}
	now, epoch := e.nowUnix(), e.cfg.Load().ReleaseEpoch
	rows := make([]ClusterRecord, 0, len(dirty))
	for key := range dirty {
		sh := &e.shards[shardForKey("ck:", key)]
		sh.mu.Lock()
		if entry := sh.clusters[key]; entry.active(now, epoch) {
			rows = append(rows, entry.record())
		}
		sh.mu.Unlock()
	}
	for i := range rows {
		e.captureTemplateStats(&rows[i])
	}
	if err := writer.UpdateAntiCyberClusterStats(ctx, rows); err != nil {
		for _, r := range rows {
			e.markClusterStats(r.ClusterKey)
		}
		return err
	}
	return nil
}
