package database

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"sync"

	"github.com/codex2api/security/antidistill"
)

// This in-memory signature avoids JSON and ciphertext allocations on unchanged
// shards. Persisted part digests remain namespace-keyed and authenticated. A
// cache entry is accepted only for the SQL lane's exact fence and position.
type warmDigestCache struct {
	mu              sync.Mutex
	source, standby warmDigests
}
type warmDigests struct {
	token, position int64
	sig             [antidistill.WarmShards][32]byte
	db              [antidistill.WarmShards]string
}

func (m *warmDigestCache) get(lane string) warmDigests {
	m.mu.Lock()
	defer m.mu.Unlock()
	if lane == "standby" {
		return m.standby
	}
	return m.source
}
func (m *warmDigestCache) put(lane string, d warmDigests) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if lane == "standby" {
		m.standby = d
	} else {
		m.source = d
	}
}

type warmHasher struct {
	h       hash.Hash
	scratch [128]byte
}

func (w *warmHasher) numbers(nums ...uint64) {
	data := w.scratch[:0]
	for _, n := range nums {
		data = binary.LittleEndian.AppendUint64(data, n)
	}
	w.h.Write(data)
}
func (w *warmHasher) str(s string) { w.numbers(uint64(len(s))); w.h.Write([]byte(s)) }
func signatureWarmShard(s *antidistill.WarmShard) [32]byte {
	w := warmHasher{h: sha256.New()}
	w.numbers(uint64(len(s.Groups)), uint64(len(s.Proofs)), uint64(len(s.Omitted)))
	for _, id := range s.Omitted {
		w.numbers(uint64(id))
	}
	for i := range s.Groups {
		g := &s.Groups[i]
		w.numbers(uint64(g.Key), g.UA, uint64(g.Axis), g.Context, uint64(g.MetaBytes), uint64(g.MetaTokens), uint64(g.Composite), uint64(len(g.Points)))
		w.h.Write(g.ID[:])
		w.str(g.Model)
		w.str(g.Endpoint)
		if q := g.Q; q != nil {
			w.numbers(1, uint64(q.Until), uint64(q.Score), uint64(q.Signals), uint64(q.Hits))
			w.str(q.Actor)
		} else {
			w.numbers(0)
		}
		for i := range g.Points {
			p := &g.Points[i]
			w.numbers(uint64(p.At), uint64(p.In), uint64(p.Cached), uint64(p.Out), uint64(p.Reason), uint64(p.Flags), p.Middle, p.Receipt.Boot, p.Receipt.Sequence)
			w.h.Write(p.Digest[:])
		}
	}
	for i := range s.Proofs {
		p := &s.Proofs[i]
		w.numbers(uint64(p.Key), p.Context, p.Cache, uint64(p.Until))
		w.h.Write(p.Digest[:])
		w.str(p.Actor)
	}
	var result [32]byte
	w.h.Sum(result[:0])
	return result
}
