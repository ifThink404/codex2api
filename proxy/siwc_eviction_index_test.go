package proxy

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

func TestSIWCEvictionOrderMatchesFullScan(t *testing.T) {
	e := newSIWCExecutor(nil)
	nodes := make([]*siwcConnection, 128)
	rng := rand.New(rand.NewSource(829))
	for i := range nodes {
		p := &siwcConnection{key: fmt.Sprint(i), stop: func() {}, active: 1}
		nodes[i] = p
		e.connections[p.key] = p
	}
	for step := 1; step <= 20000; step++ {
		p := nodes[rng.Intn(len(nodes))]
		if p.active == 0 {
			e.unlinkIdleVictim(p)
			p.active = 1
		} else {
			p.active = 0
			p.connected.Store(rng.Intn(4) > 0)
			p.completedRequests.Store(uint64(rng.Intn(5)))
			p.idleSince = time.Unix(0, int64(step))
			e.linkIdleVictim(p)
		}
		var want *siwcConnection
		for _, n := range e.connections {
			if n.active != 0 {
				continue
			}
			if want == nil || siwcIdleReclaimPriority(n) < siwcIdleReclaimPriority(want) || siwcIdleReclaimPriority(n) == siwcIdleReclaimPriority(want) && n.idleSince.Before(want.idleSince) {
				want = n
			}
		}
		if step%11 == 0 && want != nil {
			got := e.reclaimOldestIdleLocked()
			if got != want {
				t.Fatalf("step %d wrong victim", step)
			}
			got.active = 1
			e.connections[got.key] = got
		}
	}
}
