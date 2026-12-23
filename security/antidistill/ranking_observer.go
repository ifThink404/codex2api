package antidistill

import (
	"slices"
	"time"
)

// RankingActivity contains only bounded administrator display data. A zero
// Flagged count is a touch. No prompt, body, output, or API credential is sent.
type RankingActivity struct {
	Actor     ActorSummary
	APIKeyID  int64
	Inherited bool
}

type RankingObserver func(RankingActivity)

// Changing observers fences callbacks from all shards, including FinishTurn.
// An observer is called on the request path and must only accumulate in memory.
func (e *Engine) SetRankingObserver(observer RankingObserver) {
	e.lockShards()
	defer e.unlockShards()
	if observer == nil {
		e.rankingObserver.Store(nil)
		return
	}
	e.rankingObserver.Store(&observer)
}

func (e *Engine) rankingTouch(key string, at int64) {
	if observer := e.rankingObserver.Load(); observer != nil {
		(*observer)(RankingActivity{Actor: ActorSummary{ActorKey: key, LastSeen: time.Unix(0, at).UTC()}})
	}
}

// IsRankingSignal recognizes the full signal vocabulary, including zero-weight
// evidence such as inherited isolation.
func IsRankingSignal(name string) bool { return slices.Contains(signalNames[:], name) }
