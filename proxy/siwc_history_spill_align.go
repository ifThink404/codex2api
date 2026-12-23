package proxy

import "crypto/sha256"

// Alignment only changes file boundaries. A first-item hash is a hint owned
// by a live, scoped block. Before pinning that block, check the entire ordered
// sequence of normalized item digests and the logical size. No payload bytes,
// response IDs or earlier transcripts are consulted.
func (s *siwcHistorySpillCache) alignSpillLocked(p preparedResponseContext, base []spillSegment, limit int) ([]spillSegment, int64) {
	if len(s.anchors) == 0 || len(base) < 2 {
		return base, 0
	}
	scope := base[0].key.scope
	index := s.anchors[scope]
	if len(index) == 0 {
		return base, 0
	}
	var original int64
	for _, seg := range base[1:] {
		if s.blocks[seg.key] != nil {
			original += seg.bytes
		}
	}
	if p.bytes-base[0].bytes-original < spillBlockMinBytes {
		return base, original
	}
	// Bound the work even if a long array repeats the same first item
	// with a different last item. At most two extra passes over hashes.
	budget := len(p.items) * 2
	var found [spillMaxSegments]spillSegment
	n := 0
	var matched int64
	end := len(p.items)
	if s.adaptive != nil {
		end-- // the last item changes each turn
	}
	for i := 1; i < end && n < limit; {
		b := index[p.hashes[i]]
		if b == nil || b.count <= 0 || b.count > end-i {
			i++
			continue
		}
		if budget < b.count {
			break
		}
		budget -= b.count
		candidate := spillRange(p, scope, i, i+b.count)
		if candidate.key != b.key || candidate.bytes != b.logical {
			i++
			continue
		}
		found[n] = candidate
		n++
		matched += candidate.bytes
		i += b.count
	}
	// A changed opening can otherwise force every subsequent block to be
	// rewritten. Group adjacent unmatched items, including metadata, into
	// a single private gap. No additional descriptors beyond the per-entry
	// limit, and prefer the old layout on ties.
	if matched-original < spillBlockMinBytes {
		return base, original
	}
	gaps := 0
	cursor := 0
	for _, seg := range found[:n] {
		if cursor < seg.start {
			gaps++
		}
		cursor = seg.end
	}
	if cursor < len(p.items) {
		gaps++
	}
	if n+gaps > limit {
		return base, original
	}
	out := make([]spillSegment, 0, n+gaps)
	cursor = 0
	for _, seg := range found[:n] {
		if cursor < seg.start {
			out = append(out, spillRange(p, scope, cursor, seg.start))
		}
		out = append(out, seg)
		cursor = seg.end
	}
	if cursor < len(p.items) {
		out = append(out, spillRange(p, scope, cursor, len(p.items)))
	}
	return out, matched
}

func spillRange(p preparedResponseContext, scope spillScope, start, end int) spillSegment {
	h := sha256.New()
	seg := spillSegment{key: spillBlockKey{scope: scope}, start: start, end: end}
	for i := start; i < end; i++ {
		h.Write(p.hashes[i][:])
		seg.bytes += int64(len(p.items[i]))
	}
	h.Sum(seg.key.hash[:0])
	return seg
}
