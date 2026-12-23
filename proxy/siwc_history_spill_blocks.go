package proxy

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// One private scope per verified caller and upstream grant. Missing provenance
// always uses the single-response spool. Item hashes are from this admission.
type spillScope struct {
	owner, credential string
	account           int64
}
type spillBlockKey struct {
	scope spillScope
	hash  [32]byte
}
type spillBlock struct {
	key         spillBlockKey
	first       [sha256.Size]byte
	file        *continuousRetryReplay
	refs, count int
	logical     int64
}
type spillSegment struct {
	key        spillBlockKey
	start, end int
	bytes      int64
}

func spillEntryLimit() int {
	n, err := strconv.Atoi(os.Getenv("CODEX_SW_HISTORY_SPILL_ENTRIES"))
	if err != nil || n < 1 || n > 512 {
		return siwcHistorySpillMaxEntries
	}
	return n
}

const (
	maxSpillBlocks     = 512
	spillBlockMinBytes = 256 << 10
	spillMaxSegments   = 32
)

// Keep the established grouping whenever it fits, including large single
// items. Changing the chunk size there would invalidate reusable prefixes.
// Only histories that would have fallen back to one file use a larger target.
func spillNeedsLargerBlocks(items []json.RawMessage, payload int64) bool {
	if payload <= (spillMaxSegments-1)*spillBlockMinBytes {
		return false
	}
	segments, used := 0, 0
	for _, raw := range items {
		used += len(raw)
		if used >= spillBlockMinBytes {
			segments++
			used = 0
		}
	}
	if used != 0 {
		segments++
	}
	return segments >= spillMaxSegments
}

// Preserve stable boundaries as a transcript grows. At 256 KiB per block
// many 8 MiB histories previously exceeded 32 segments and reverted to a
// whole-file write on every turn. Use powers of two and leave room for the
// metadata block in each entry's share of the descriptor budget.
func spillBlockTarget(payload int64, entries int) int64 {
	blocks := min(spillMaxSegments, maxSpillBlocks/max(1, entries)) - 1
	if blocks < 1 || payload <= 0 {
		return 0
	}
	target := int64(spillBlockMinBytes)
	for target <= (payload-1)/int64(blocks) {
		if target >= 1<<62 {
			return 0
		}
		target *= 2
	}
	return target
}

func (s *siwcHistorySpillCache) putPrepared(key, owner string, p preparedResponseContext, config responseCacheConfig) error {
	if (!s.deduplicate && (s.adaptive == nil || p.bytes < 1<<20)) || !p.normalized || p.bytes < spillBlockMinBytes || len(p.items) < 3 || len(p.hashes) != len(p.items) || !strings.HasPrefix(owner, "siwc:") || len(owner) <= len("siwc:") || owner == "siwc:anon" {
		return s.put(key, p.items, config)
	}
	var meta siwcHistoryMetadata
	if len(p.items[0]) > 64<<10 || json.Unmarshal(p.items[0], &meta) != nil || meta.Type != siwcHistoryMetadataType || meta.AccountID <= 0 || meta.CredentialOwner == "" || meta.Items == nil || *meta.Items != len(p.items)-1 {
		return s.put(key, p.items, config)
	}
	if p.bytes > config.reconstructMaxBytes || config.ttl <= 0 || len(p.items) > siwcHistoryMaxItems+1 {
		return errContinuousRetryReplayLimitExceeded
	}
	target := int64(spillBlockMinBytes)
	payload := p.bytes - int64(len(p.items[0]))
	limit := spillMaxSegments
	if s.adaptive != nil {
		// Leave one descriptor for metadata and one for a changing suffix.
		// Even unrelated histories can occupy every configured entry.
		limit = min(spillMaxSegments, maxSpillBlocks/max(1, s.maxEntries))
		if limit < 3 {
			return s.put(key, p.items, config)
		}
		for target <= (payload-1)/int64(limit-2) {
			if target >= 1<<62 {
				return s.put(key, p.items, config)
			}
			target *= 2
		}
	} else if spillNeedsLargerBlocks(p.items[1:], payload) {
		target = spillBlockTarget(payload, s.maxEntries)
		if target == 0 {
			return s.put(key, p.items, config)
		}
	}
	scope := spillScope{owner: owner, account: meta.AccountID, credential: meta.CredentialOwner}
	var segments []spillSegment
	for start := 0; start < len(p.items); {
		// Keep the changing metadata separate. Bound new descriptors per snapshot.
		end := start
		var logical int64
		sum := sha256.New()
		for end < len(p.items) {
			logical += int64(len(p.items[end]))
			sum.Write(p.hashes[end][:])
			end++
			if start == 0 || logical >= target || (s.adaptive != nil && end == len(p.items)-1) {
				break
			}
		}
		var digest [32]byte
		sum.Sum(digest[:0])
		segments = append(segments, spillSegment{key: spillBlockKey{scope, digest}, start: start, end: end, bytes: logical})
		if len(segments) > limit {
			return s.put(key, p.items, config)
		}
		start = end
	}
	promoted := true
	if s.adaptive != nil {
		var hasAnchors bool
		promoted, hasAnchors = s.spillAdmission(scope, segments, payload, config.ttl)
		if !promoted && !hasAnchors {
			return s.put(key, p.items, config)
		}
	}
	err := s.putSegments(key, p, segments, config, limit, promoted)
	// The single-file representation has fewer frame headers and descriptors.
	// Keep admitting entries that fit that format at the edge of the budget.
	if errors.Is(err, errContinuousRetryReplayLimitExceeded) {
		return s.put(key, p.items, config)
	}
	return err
}

func (s *siwcHistorySpillCache) releaseBlock(b *spillBlock) {
	b.refs--
	if b.refs == 0 {
		delete(s.blocks, b.key)
		if index := s.anchors[b.key.scope]; index[b.first] == b {
			delete(index, b.first)
			if len(index) == 0 {
				delete(s.anchors, b.key.scope)
			}
		}
		s.bytes -= b.file.size
		_ = b.file.Close()
	}
}

func (s *siwcHistorySpillCache) putSegments(key string, p preparedResponseContext, segments []spillSegment, config responseCacheConfig, limit int, promoted bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.maxEntries <= 0 || p.bytes+int64(8*(len(p.items)+len(segments))) > s.maxBytes || (!promoted && len(s.anchors) == 0) {
		return errContinuousRetryReplayLimitExceeded
	}
	s.cleanupLocked(time.Now())
	segments, matched := s.alignSpillLocked(p, segments, limit)
	payload := p.bytes - int64(len(p.items[0]))
	if !promoted && (matched < spillBlockMinBytes || matched < payload/4) {
		return errContinuousRetryReplayLimitExceeded
	}
	if p.bytes+int64(8*(len(p.items)+len(segments))) > s.maxBytes {
		return errContinuousRetryReplayLimitExceeded
	}
	if s.blocks == nil {
		s.blocks = make(map[spillBlockKey]*spillBlock)
	}
	refs := make([]*spillBlock, len(segments))
	defer func() {
		for _, b := range refs {
			if b != nil {
				s.releaseBlock(b)
			}
		}
	}()
	missing := make(map[spillBlockKey]int64)
	var needed int64
	for i, seg := range segments {
		if b := s.blocks[seg.key]; b != nil {
			b.refs++
			refs[i] = b
			continue
		}
		if _, ok := missing[seg.key]; !ok {
			size := seg.bytes + int64(8*(seg.end-seg.start+1))
			missing[seg.key] = size
			needed += size
		}
	}
	// A burst of unrelated histories can exhaust block descriptors long
	// before reaching the byte or entry budget. Fall back to one private file
	// for the new entry instead of evicting still-usable conversations.
	if len(s.blocks)+len(missing) > maxSpillBlocks {
		return errContinuousRetryReplayLimitExceeded
	}
	old := s.entries[key]
	for s.bytes+needed > s.maxBytes || old == nil && len(s.entries) >= s.maxEntries {
		victim := s.lru.Back()
		if victim == nil {
			return errContinuousRetryReplayLimitExceeded
		}
		if victim.Value == old && victim.Prev() != nil {
			victim = victim.Prev()
		}
		if victim.Value == old {
			old = nil
		}
		s.removeLocked(victim.Value.(*siwcHistorySpillEntry))
		s.evictions++
	}
	var writer *bufio.Writer
	for i, seg := range segments {
		if refs[i] != nil {
			continue
		}
		b := s.blocks[seg.key]
		if b == nil {
			storage := newContinuousRetryReplayWithLimits(0, missing[seg.key])
			if writer == nil {
				writer = bufio.NewWriterSize(storage, 32<<10)
			} else {
				writer.Reset(storage)
			}
			if err := writeSpillItems(writer, p.items[seg.start:seg.end]); err != nil {
				_ = storage.Close()
				return err
			}
			b = &spillBlock{key: seg.key, file: storage, count: seg.end - seg.start, logical: seg.bytes}
			if seg.start > 0 && seg.bytes >= spillBlockMinBytes {
				if s.anchors == nil {
					s.anchors = make(map[spillScope]map[[32]byte]*spillBlock)
				}
				index := s.anchors[seg.key.scope]
				if index == nil {
					index = make(map[[32]byte]*spillBlock)
					s.anchors[seg.key.scope] = index
				}
				b.first = p.hashes[seg.start]
				index[b.first] = b
			}
			s.blocks[seg.key] = b
			s.bytes += storage.size
			s.writtenBytes += uint64(storage.size)
		}
		b.refs++
		refs[i] = b
	}
	if old != nil {
		s.removeLocked(old)
	}
	entry := &siwcHistorySpillEntry{key: key, blocks: refs, bytes: p.bytes, items: len(p.items), expiresAt: time.Now().Add(config.ttl)}
	if s.entries == nil {
		s.entries = make(map[string]*siwcHistorySpillEntry)
	}
	entry.element = s.lru.PushFront(entry)
	s.entries[key] = entry
	s.writes++
	s.keys.Store(key, struct{}{})
	refs = nil // transfer every pin to the published entry
	return nil
}

func readSpillSegment(reader *bufio.Reader, storage *continuousRetryReplay, count int, logical int64) ([]json.RawMessage, error) {
	source, err := storage.reader()
	if err != nil {
		return nil, err
	}
	if storage.size != logical+8*int64(count+1) {
		return nil, errors.New("invalid spill segment size")
	}
	reader.Reset(source)
	return decodeSpillItems(reader, count, logical)
}

func readSpillEntry(entry *siwcHistorySpillEntry) ([]json.RawMessage, uint64, error) {
	reader := bufio.NewReaderSize(nil, 32<<10)
	if entry.storage != nil {
		items, err := readSpillSegment(reader, entry.storage, entry.items, entry.bytes)
		return items, uint64(entry.storage.size), err
	}
	items := make([]json.RawMessage, 0, entry.items)
	var read uint64
	for _, b := range entry.blocks {
		part, err := readSpillSegment(reader, b.file, b.count, b.logical)
		if err != nil {
			return nil, read, err
		}
		items = append(items, part...)
		read += uint64(b.file.size)
	}
	if len(items) != entry.items {
		return nil, read, io.ErrUnexpectedEOF
	}
	return items, read, nil
}
