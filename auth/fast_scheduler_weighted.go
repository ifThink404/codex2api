package auth

import (
	"container/heap"
	"math"
	"math/rand/v2"

	"github.com/codex2api/database"
)

// SetDispatchMinWeight sets the weight floor used by the weighted mode for
// accounts whose dispatch score is at or below it.
func (s *FastScheduler) SetDispatchMinWeight(weight float64) {
	if s == nil {
		return
	}
	if !(weight >= database.MinDispatchMinWeight) {
		weight = database.DefaultDispatchMinWeight
	}
	s.mu.Lock()
	s.minWeight = weight
	s.mu.Unlock()
}

// weightedVisitOrder yields the positions of a bucket segment in weighted
// rendezvous order: each entry gets key -ln(u)/w with u = hash(seed, dbID) in
// (0,1) and w its dispatch score, and entries are visited by ascending key.
// The first entry is entry i with probability w_i/Σw, and skipping an
// unavailable entry hands its share to the rest in proportion to their
// weights. A session's affinity hash as the seed keeps the session on the
// same account while the weights hold; otherwise the seed is random.
type weightedVisitOrder []weightedSlot

type weightedSlot struct {
	key float64
	pos int
}

func (h weightedVisitOrder) Len() int           { return len(h) }
func (h weightedVisitOrder) Less(i, j int) bool { return h[i].key < h[j].key }
func (h weightedVisitOrder) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *weightedVisitOrder) Push(x any)        { *h = append(*h, x.(weightedSlot)) }
func (h *weightedVisitOrder) Pop() any {
	old := *h
	last := old[len(old)-1]
	*h = old[:len(old)-1]
	return last
}

// newWeightedVisitOrderLocked returns nil unless the weighted mode is active.
// Callers hold s.mu.
func (s *FastScheduler) newWeightedVisitOrderLocked(bucket []fastSchedulerEntry, rangeStart, rangeEnd int, affinityHash *uint64) *weightedVisitOrder {
	if s.schedulerMode != database.SchedulerModeWeighted || rangeEnd-rangeStart <= 1 {
		return nil
	}
	seed := rand.Uint64()
	if affinityHash != nil {
		seed = *affinityHash
	}
	floor := s.minWeight
	if !(floor >= database.MinDispatchMinWeight) {
		floor = database.DefaultDispatchMinWeight
	}
	order := make(weightedVisitOrder, 0, rangeEnd-rangeStart)
	for pos := rangeStart; pos < rangeEnd; pos++ {
		entry := &bucket[pos]
		order = append(order, weightedSlot{key: weightedRendezvousKey(seed, entry.dbID, math.Max(entry.dispatchScore, floor)), pos: pos})
	}
	heap.Init(&order)
	return &order
}

// next returns the next bucket position to visit.
func (h *weightedVisitOrder) next() int {
	return heap.Pop(h).(weightedSlot).pos
}

func weightedRendezvousKey(seed uint64, dbID int64, weight float64) float64 {
	h := splitmix64(seed ^ splitmix64(uint64(dbID)))
	u := (float64(h>>11) + 0.5) / (1 << 53) // uniform in (0,1)
	return -math.Log(u) / weight
}

func splitmix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// balanceCompareLocked orders two candidates for fresh-session balancing. In
// weighted mode the primary key is load divided by weight, so at equilibrium
// each account carries load in proportion to its dispatch score instead of
// all accounts carrying the same load; ties fall back to the mode's usual
// comparison. Other modes compare load only, as before. Callers hold s.mu.
func (s *FastScheduler) balanceCompareLocked(b *freshSessionBalance, a sessionBalanceLoad, aScore float64, c sessionBalanceLoad, cScore float64) int {
	if s.schedulerMode != database.SchedulerModeWeighted {
		return b.compare(a, c)
	}
	floor := s.minWeight
	if !(floor >= database.MinDispatchMinWeight) {
		floor = database.DefaultDispatchMinWeight
	}
	pressure := func(load sessionBalanceLoad, score float64) float64 {
		n, d := load.occupied, load.requestLimit
		if b.mode == database.SessionBalanceSession {
			n, d = sessionBalancePressure(load)
		}
		return float64(max(0, n)) / float64(max(1, d)) / math.Max(score, floor)
	}
	pa, pc := pressure(a, aScore), pressure(c, cScore)
	switch {
	case pa < pc:
		return -1
	case pa > pc:
		return 1
	}
	return b.compare(a, c)
}
