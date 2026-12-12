package anticyber

import (
	"context"
	"log"
	"sync"
	"time"
)

// ClusterRecord is the persistence-neutral representation of a quarantined anchor.
type ClusterRecord struct {
	ClusterKey  string
	AnchorKind  string
	ExactHash   string
	SimHash     uint64
	ValidLen    int
	Category    string
	Source      string
	ActorKey    string
	Tag         string
	Preview     string
	HitCount    int64
	FirstSeenAt time.Time
	LastSeenAt  time.Time
	ExpiresAt       time.Time
	Epoch           int64
	Sketch          [minSketchSize]uint64
	StrictMalicious bool
}

type IncidentSeed struct {
	PromptText  string
	ErrorCode   string
	APIKeyID    int64
	Endpoint    string
	Model       string
	SessionHash string
	CreatedAt   time.Time
}

// Store persists anti-cyber settings, clusters and events. Implementations must
// be safe for concurrent use. Hot-path request evaluation never waits on Store.
type Store interface {
	UpsertAntiCyberCluster(ctx context.Context, rec ClusterRecord) error
	InsertAntiCyberEvent(ctx context.Context, ev EventView) error
	LoadActiveAntiCyberClusters(ctx context.Context, since time.Time, limit int) ([]ClusterRecord, error)
	LoadRecentCyberIncidentSeeds(ctx context.Context, since time.Time, limit int) ([]IncidentSeed, error)
	MarkAntiCyberClusterReleased(ctx context.Context, clusterKey string) error
	MarkAllAntiCyberClustersReleased(ctx context.Context, epoch int64) error
}

type persistOp struct {
	kind  uint8 // 1=cluster, 2=event
	rec   ClusterRecord
	event EventView
}

type asyncPersister struct {
	store Store
	ch    chan persistOp
	once  sync.Once
	stop  chan struct{}
	wg    sync.WaitGroup
}

func newAsyncPersister(store Store) *asyncPersister {
	p := &asyncPersister{
		store: store,
		ch:    make(chan persistOp, 4096),
		stop:  make(chan struct{}),
	}
	p.wg.Add(2)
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

func (p *asyncPersister) worker() {
	defer p.wg.Done()
	for {
		select {
		case <-p.stop:
			return
		case op := <-p.ch:
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			var err error
			switch op.kind {
			case 1:
				err = p.store.UpsertAntiCyberCluster(ctx, op.rec)
			case 2:
				err = p.store.InsertAntiCyberEvent(ctx, op.event)
			}
			cancel()
			if err != nil {
				log.Printf("[AntiCyber] async persist kind=%d failed: %v", op.kind, err)
			}
		}
	}
}

func (p *asyncPersister) Close() {
	if p == nil {
		return
	}
	p.once.Do(func() { close(p.stop) })
	p.wg.Wait()
}
