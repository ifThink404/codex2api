package antidistill

import (
	"encoding/binary"
	"math/bits"
)

// promptIndex maps 96-bit digests to one-based slots. Only slot IDs occupy the
// buckets. At 64 distinct prompts this costs 256 bytes, without duplicating the
// digests or reserving full fingerprint records in empty buckets.
type promptIndex struct {
	buckets []uint16
	count   int
}

func digestBucket(d promptDigest, mask int) int {
	h := binary.LittleEndian.Uint64(d[:8]) ^ bits.RotateLeft64(uint64(binary.LittleEndian.Uint32(d[8:])), 27)
	return int(mix64(h)) & mask
}

func (t *promptIndex) bucket(d promptDigest, slots []promptRefs) int {
	mask := len(t.buckets) - 1
	i := digestBucket(d, mask)
	for {
		id := t.buckets[i]
		if id == 0 || slots[id-1].digest == d {
			return i
		}
		i = (i + 1) & mask
	}
}

func (t *promptIndex) get(d promptDigest, slots []promptRefs) uint16 {
	if t.count == 0 {
		return 0
	}
	return t.buckets[t.bucket(d, slots)]
}

func (t *promptIndex) add(id uint16, slots []promptRefs) {
	if (t.count+1)*4 > len(t.buckets)*3 {
		old := t.buckets
		t.buckets = make([]uint16, max(8, 2*len(old)))
		for _, existing := range old {
			if existing != 0 {
				t.buckets[t.bucket(slots[existing-1].digest, slots)] = existing
			}
		}
	}
	t.buckets[t.bucket(slots[id-1].digest, slots)] = id
	t.count++
}

func (t *promptIndex) remove(d promptDigest, slots []promptRefs) {
	hole := t.bucket(d, slots)
	mask := len(t.buckets) - 1
	// Backward-shift deletion keeps all probe chains intact without tombstones.
	for i := (hole + 1) & mask; t.buckets[i] != 0; i = (i + 1) & mask {
		id := t.buckets[i]
		home := digestBucket(slots[id-1].digest, mask)
		if (hole-home)&mask < (i-home)&mask {
			t.buckets[hole] = id
			hole = i
		}
	}
	t.buckets[hole] = 0
	t.count--
}
