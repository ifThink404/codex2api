package anticyber

import (
	"context"
	"time"
)

type clusterWalker interface {
	WalkActiveAntiCyberClusters(context.Context, time.Time, int, func(ClusterRecord)) error
}

type legacyL1Store interface {
	PromoteScopedLegacyL1(context.Context, time.Time, int64, int, int) error
}

// RestorePersisted runs before the gateway starts accepting connections.
// Previously classified state has all lookup keys, scope and the original
// absolute expiry. A clipped legacy preview may be missing the original L1
// match. Recover it only when the original scoped decision corroborates it.
func (e *Engine) RestorePersisted(ctx context.Context) (int, error) {
	if e == nil || e.persister == nil {
		return 0, nil
	}
	e.beginReplay()
	defer e.endReplay()
	return e.restoreConfirmed(ctx)
}

func (e *Engine) restoreConfirmed(ctx context.Context) (int, error) {
	walker, ok := e.persister.store.(clusterWalker)
	if !ok || e.confirmedRestored {
		return 0, nil
	}
	loaded := 0
	now := time.Unix(e.nowUnix(), 0).UTC()
	var upgradeErr error
	if legacy, ok := e.persister.store.(legacyL1Store); ok {
		cc := e.cfg.Load()
		upgradeErr = legacy.PromoteScopedLegacyL1(ctx, now, cc.ReleaseEpoch, cc.L1BlockThreshold, clusterStateVersion)
	}
	err := walker.WalkActiveAntiCyberClusters(ctx, now, clusterStateVersion, func(rec ClusterRecord) {
		if e.restoreActive(rec) {
			loaded++
		}
	})
	// Still restore confirmed rules if the legacy lookup failed. Never proceed
	// to destructive legacy cleanup on incomplete evidence.
	if err == nil {
		err = upgradeErr
	}
	e.confirmedRestored = err == nil
	return loaded, err
}

func (e *Engine) restoreActive(rec ClusterRecord) bool {
	e.learningMu.Lock()
	defer e.learningMu.Unlock()
	now := e.nowUnix()
	_, released := e.releasedDuringReplay[rec.ClusterKey]
	if released || rec.ExpiresAt.Unix() <= now || rec.Epoch < e.cfg.Load().ReleaseEpoch || e.replayAlreadyCovered(rec.ClusterKey, now, rec.ExpiresAt.Unix(), rec.Epoch) {
		return false
	}
	e.restoreCluster(rec)
	return true
}

func (e *Engine) restoreLegacy(ctx context.Context, now time.Time, cc *compiledConfig, noSignal map[string]struct{}) (int, error) {
	p := e.persister
	var stale []string
	loaded := 0
	visit := func(rec ClusterRecord) {
		if rec.Epoch < e.cfg.Load().ReleaseEpoch || !rec.ExpiresAt.After(now) {
			return
		}
		if rec.StateVersion == 0 && e.shouldReleaseNoSignalWarmupCluster(rec, noSignal) {
			if cc.learningEnabled() {
				stale = append(stale, rec.ClusterKey)
			}
			return
		}
		if e.restoreActive(rec) {
			loaded++
		}
	}
	if walker, ok := p.store.(clusterWalker); ok {
		if err := walker.WalkActiveAntiCyberClusters(ctx, now, 0, visit); err != nil {
			return loaded, err
		}
	} else {
		rows, err := p.store.LoadActiveAntiCyberClusters(ctx, now, 5000)
		if err != nil {
			return loaded, err
		}
		for _, rec := range rows {
			if ctx.Err() != nil {
				return loaded, ctx.Err()
			}
			visit(rec)
		}
	}
	// Release only after the read cursor is closed. A newer live decision
	// for the same key supersedes the old preview.
	for _, key := range stale {
		if ctx.Err() != nil {
			return loaded, ctx.Err()
		}
		if cc != e.cfg.Load() {
			break
		}
		p.clusterWrites.Lock()
		sh := &e.shards[shardForKey("ck:", key)]
		sh.mu.Lock()
		current := sh.clusters[key].active(e.nowUnix(), cc.ReleaseEpoch)
		sh.mu.Unlock()
		if !current {
			releaseCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			err := p.store.MarkAntiCyberClusterReleased(releaseCtx, key)
			cancel()
			if err != nil {
				p.clusterWrites.Unlock()
				return loaded, err
			}
		}
		p.clusterWrites.Unlock()
	}
	return loaded, nil
}
