package anticyber

import (
	"context"
	"strings"
	"time"

	"github.com/codex2api/security/promptfilter"
)

const maxReplaySeeds = 2000

type reportingSeedStore interface {
	LoadRecentCyberIncidentSeedsWithStats(context.Context, time.Time, int, *ReplayStats) ([]IncidentSeed, error)
}

func loadReplaySeeds(ctx context.Context, store Store, since time.Time, report *ReplayStats) ([]IncidentSeed, error) {
	if s, ok := store.(reportingSeedStore); ok {
		return s.LoadRecentCyberIncidentSeedsWithStats(ctx, since, maxReplaySeeds, report)
	}
	return store.LoadRecentCyberIncidentSeeds(ctx, since, maxReplaySeeds)
}

// Release never waits for a database scan. Keep only the keys released while
// this batch is running, so an older snapshot cannot re-arm them.
func (e *Engine) beginReplay() {
	e.replayMu.Lock()
	e.persister.clusterWrites.RLock()
	e.learningMu.Lock()
	e.releasedDuringReplay = make(map[string]struct{})
	e.learningMu.Unlock()
	e.persister.clusterWrites.RUnlock()
}

func (e *Engine) endReplay() {
	e.learningMu.Lock()
	e.releasedDuringReplay = nil
	e.learningMu.Unlock()
	e.replayMu.Unlock()
}

func (e *Engine) publishReplay(r ReplayStats, status string) {
	r.Status = status
	e.lastReplay.Store(&r)
}

func (e *Engine) finishReplay(cc *compiledConfig, r ReplayStats, err error) {
	switch {
	case err != nil:
		e.publishReplay(r, "failed")
	case cc != e.cfg.Load():
		e.publishReplay(r, "interrupted")
	default:
		e.publishReplay(r, "complete")
	}
}

func (e *Engine) replayAlreadyCovered(key string, now, expiresAt, epoch int64) bool {
	sh := &e.shards[shardForKey("ck:", key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	old := sh.clusters[key]
	return old.active(now, epoch) && (old.expiresAt >= expiresAt || old.source == SourceManual || old.source == SourceAdminObserve)
}

// Both paths use the same incident loader, eligibility checks and expiry.
// Activating L2 does not reload persisted clusters over newer live decisions.
func (e *Engine) importRecentHistory(ctx context.Context) (err error) {
	if e.persister == nil {
		return nil
	}
	e.beginReplay()
	defer e.endReplay()
	cc := e.cfg.Load()
	if !cc.learningEnabled() {
		return nil
	}
	report := ReplayStats{Trigger: "activation"}
	e.publishReplay(report, "running")
	defer func() { e.finishReplay(cc, report, err) }()
	since := time.Unix(e.nowUnix()-int64(cc.QuarantineTTLSeconds), 0).UTC()
	seeds, err := loadReplaySeeds(ctx, e.persister.store, since, &report)
	if err != nil {
		return err
	}
	_, err = e.replaySeeds(ctx, cc, seeds, &report)
	return err
}

func (e *Engine) replaySeeds(ctx context.Context, cc *compiledConfig, seeds []IncidentSeed, report *ReplayStats) (int, error) {
	loaded := 0
	var pending []string
	flush := func() error {
		err := e.persistClusters(ctx, pending)
		pending = pending[:0]
		return err
	}
	report.Candidates = len(seeds)
	lifetime := time.Duration(cc.QuarantineTTLSeconds) * time.Second
	// Process chronologically. A restart must not extend a sample's TTL
	// or override an administrator release made during this warmup.
	for i := len(seeds) - 1; i >= 0; i-- {
		if ctx.Err() != nil {
			_ = flush()
			return loaded, ctx.Err()
		}
		if cc != e.cfg.Load() {
			break
		}
		seed := seeds[i]
		if seed.ErrorCode == "cyber_policy" {
			report.CYCandidates++
		}
		if cc.ReleaseBeforeMS > 0 && !seed.CreatedAt.IsZero() && seed.CreatedAt.UnixMilli() <= cc.ReleaseBeforeMS {
			report.Skipped++
			continue
		}
		if strings.TrimSpace(seed.PromptText) == "" && strings.TrimSpace(seed.RecentUser) == "" {
			report.Skipped++
			continue
		}
		var expiresAt int64
		if !seed.CreatedAt.IsZero() {
			expiresAt = seed.CreatedAt.Add(lifetime).Unix()
		}
		cat := "upstream_cyber"
		switch seed.ErrorCode {
		case "bio_policy":
			cat = "bio_policy"
		case "invalid_prompt":
			cat = "upstream_invalid_prompt"
		}
		var segments []SegmentInput
		if seed.RecentUser != "" {
			segments = append(segments, SegmentInput{Origin: promptfilter.OriginHistory, Role: "user", Text: seed.RecentUser})
			if seed.PromptText != "" {
				segments = append(segments, SegmentInput{Origin: promptfilter.OriginCurrentUser, Role: "user", Text: seed.PromptText})
			}
		}
		res := e.applyIncident(cc, IncidentInput{
			RequestID: seed.RequestID, repeatOnly: seed.RepeatOnly,
			Source: SourceDBWarmup, ErrorCode: seed.ErrorCode, Category: cat,
			PromptText: seed.PromptText, APIKeyID: seed.APIKeyID, Segments: segments, replayUntil: expiresAt, releasedKeys: seed.ReleasedKeys,
			Endpoint: seed.Endpoint, Model: seed.Model, SessionHash: seed.SessionHash, GatewayUserID: seed.GatewayUserID, VerifiedUserID: seed.VerifiedUserID,
		})
		switch {
		case res.Accepted:
			if seed.ErrorCode == "cyber_policy" {
				report.CYAccepted++
			}
			if res.Corroborated {
				report.Corroborated++
			}
			loaded++
			report.Accepted++
			pending = append(pending, res.ClusterKeys...)
			if len(pending) >= 40 {
				if err := flush(); err != nil {
					return loaded, err
				}
			}
		case res.SkipReason == "expired":
			report.Expired++
		case res.SkipReason == "unchanged":
			report.Unchanged++
		case res.SkipReason == "awaiting_confirmation" || res.SkipReason == "same_observation":
			report.Pending++
		default:
			report.Skipped++
		}
	}

	return loaded, flush()
}
