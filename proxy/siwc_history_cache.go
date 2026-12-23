package proxy

import (
	"bufio"
	"container/list"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"time"
	"weak"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
)

const (
	siwcHistoryMaxItems = 8192
	// The spill budget is disk space, not an additional heap cache. Each entry
	// also obeys the existing response-cache reconstruction limit and TTL.
	siwcHistorySpillMaxEntries = 64
)

// Only bounded state/size diagnostics are recorded, never prompts, attachment
// contents, credentials, owner keys or temporary filenames.
type siwcHistoryCacheDiagnostic struct {
	Result string `json:"result"`
	Local  string `json:"local,omitempty"`
	Shared string `json:"shared,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"`
	Items  int    `json:"items,omitempty"`
}

// History failures can happen before any transport attempt exists. Retain
// their diagnostics on a not-started placeholder instead of silently dropping
// them; the executor carries the lookup fields into the actual HTTP/WS attempt.
func siwcDiagnosticObserver(ctx context.Context) *TransportObserver {
	audit := upstreamTraceFromContext(ctx)
	if audit == nil {
		return nil
	}
	audit.mu.Lock()
	defer audit.mu.Unlock()
	if audit.current == nil {
		audit.current = &upstreamTraceAttempt{transport: UpstreamTransportDiagnostic{
			Transport: "not_started", EgressKind: "unknown", PublicEgressIPStatus: "not_observed", SendPhase: "before_payload",
		}}
	}
	return &TransportObserver{audit: audit, attempt: audit.current}
}

func recordSIWCHistoryCache(ctx context.Context, result siwcHistoryCacheDiagnostic) {
	siwcDiagnosticObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
		copy := siwcContinuationDiagnostic{}
		if d.SIWC != nil {
			copy = *d.SIWC
		}
		copy.HistoryCache = &result
		d.SIWC = &copy
	})
}

func recordSIWCHistoryLookup(ctx context.Context, result, source string) {
	siwcDiagnosticObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
		copy := siwcContinuationDiagnostic{}
		if d.SIWC != nil {
			copy = *d.SIWC
		}
		copy.HistoryLookup, copy.HistorySource = result, source
		d.SIWC = &copy
	})
}

func setSIWCHistory(ctx context.Context, owner, id string, items []json.RawMessage) siwcHistoryCacheDiagnostic {
	diag, _ := storeSIWCHistory(ctx, owner, id, items)
	return diag
}

// The WS prefix compares the exact pre-normalization item bytes. Admission
// already digests those bytes, even if the normalized cache representation differs.
func storeSIWCHistory(ctx context.Context, owner, id string, items []json.RawMessage) (siwcHistoryCacheDiagnostic, [][32]byte) {
	diag := siwcHistoryCacheDiagnostic{Result: "unavailable", Bytes: responseContextLogicalBytes(items), Items: len(items) - 1}
	respCache.mu.RLock()
	config, backend := respCache.config, respCache.runtimeCache
	respCache.mu.RUnlock()
	if len(items) > siwcHistoryMaxItems+1 {
		diag.Result = "item_limit"
		return diag, nil
	}
	if diag.Bytes > config.reconstructMaxBytes {
		diag.Result = "reconstruction_limit"
		return diag, nil
	}
	if err := ctx.Err(); err != nil {
		diag.Result = "canceled"
		return diag, nil
	}
	key := responseCacheStoreKey(owner, id)
	prepared, admitted, _ := admitPreparedResponseCache(key, items)
	runtimeItems := prepared.items
	if admitted {
		diag.Local = "memory"
	} else if config.maxBytes > 0 && config.maxEntries > 0 {
		if err := siwcHistorySpill.putPrepared(key, owner, prepared, config); err == nil {
			diag.Local = "tempfile"
		} else {
			diag.Local = "storage_error"
			if errors.Is(err, errContinuousRetryReplayLimitExceeded) {
				diag.Local = "spill_limit"
			}
		}
	} else {
		diag.Local = "disabled"
	}
	if backend != nil {
		if _, immutableWriter := backend.(cache.PreparedResponseContextWriter); !immutableWriter {
			runtimeItems = cloneResponseContextItems(runtimeItems)
		}
		// A completion can be followed immediately on another instance. Commit
		// this SIWC history before emitting it, rather than queueing a clone in
		// the generic background writer. Respect cancellation and bound waiting.
		writeCtx, cancel := context.WithTimeout(ctx, responseCacheBackendWriteTimeout)
		err := writePreparedResponseContext(writeCtx, backend, key, owner, runtimeItems, prepared.hashes, prepared.normalized, config.ttl)
		cancel()
		diag.Shared = "written"
		if err != nil {
			diag.Shared = "write_error"
			if errors.Is(err, cache.ErrResponseContextBudget) {
				diag.Shared = "capacity_exhausted"
			} else if errors.Is(err, cache.ErrResponseContextTooLarge) {
				diag.Shared = "reconstruction_limit"
			} else if errors.Is(err, context.DeadlineExceeded) {
				diag.Shared = "write_timeout"
			} else if errors.Is(err, context.Canceled) {
				diag.Shared = "canceled"
			}
		}
	}
	if diag.Local == "memory" || diag.Local == "tempfile" || diag.Shared == "written" {
		diag.Result = "saved"
	}
	// A cache outage must not turn an already successful model generation into
	// a truncated stream. The next turn can still use its live WS or full input;
	// diagnostics say explicitly when ID-only replay is unavailable.
	return diag, prepared.wireHashes
}

// Routing may read a full transcript to check its metadata before the
// selected account restores it. The probe belongs to this request only.
// No disk data is pinned while the request waits for a slot. Collection
// simply restores the ordinary file read.
type siwcSpillProbeKey struct{}

type siwcSpillProbe struct {
	owner, id string
	read      weak.Pointer[siwcSpillRead] // accessed only under the spill cache mutex
}

type siwcSpillRead struct {
	entry *siwcHistorySpillEntry
	items []json.RawMessage
}

func withSIWCSpillProbe(ctx context.Context, owner, id string) context.Context {
	return context.WithValue(ctx, siwcSpillProbeKey{}, &siwcSpillProbe{owner: owner, id: id})
}

func getSIWCHistory(ctx context.Context, owner, id string) responseCacheLookupResult {
	return lookupSIWCHistory(ctx, owner, id, false)
}

func lookupSIWCHistory(ctx context.Context, owner, id string, checkingMetadata bool) responseCacheLookupResult {
	siwcDiagnosticObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
		copy := siwcContinuationDiagnostic{}
		if d.SIWC != nil {
			copy = *d.SIWC
		}
		copy.PreviousResponseHash = siwcQueueIDHash(id)
		d.SIWC = &copy
	})
	cacheOwner := siwcHistoryOwner(owner)
	respCache.mu.RLock()
	config := respCache.config
	respCache.mu.RUnlock()
	key := responseCacheStoreKey(cacheOwner, id)
	var probe *siwcSpillProbe
	if ctx != nil {
		if read, _ := ctx.Value(siwcSpillProbeKey{}).(*siwcSpillProbe); read != nil && read.owner == owner && read.id == id {
			probe = read
		}
	}
	items, spillStatus := siwcHistorySpill.readForRequest(key, config, probe, checkingMetadata)
	if spillStatus == "hit" {
		result := responseCacheLookupResult{Items: items, Kind: responseCacheLookupHit, Source: responseCacheSourceLocal}
		recordResponseCacheLookup(cacheOwner, result)
		recordSIWCHistoryLookup(ctx, "hit", "tempfile")
		return result
	}
	result := getResponseCacheForReplay(cacheOwner, id)
	source := ""
	if result.Source == responseCacheSourceLocal {
		source = "memory"
	} else if result.Source == responseCacheSourceBackend {
		source = "shared"
	}
	status := "miss"
	switch result.Kind {
	case responseCacheLookupHit:
		status = "hit"
		if len(result.Items) > siwcHistoryMaxItems+1 || responseContextLogicalBytes(result.Items) > config.reconstructMaxBytes {
			result = responseCacheLookupResult{Kind: responseCacheLookupReconstructionTooLarge}
			status = "reconstruction_limit"
		}
	case responseCacheLookupExpired:
		status = "expired"
	case responseCacheLookupKnownEvicted:
		status = "evicted"
	case responseCacheLookupKnownOversize:
		status = "local_entry_limit"
	case responseCacheLookupReconstructionTooLarge:
		status = "reconstruction_limit"
	case responseCacheLookupBackendCorrupt:
		status = "shared_corrupt"
	case responseCacheLookupBackendError:
		status = "shared_error"
	}
	if spillStatus != "miss" && (result.Kind == responseCacheLookupMiss || result.Kind == responseCacheLookupKnownOversize) {
		status, source = spillStatus, "tempfile"
	}
	recordSIWCHistoryLookup(ctx, status, source)
	return result
}

type siwcHistorySpillEntry struct {
	key       string
	storage   *continuousRetryReplay
	blocks    []*spillBlock
	bytes     int64
	items     int
	expiresAt time.Time
	element   *list.Element
}

// File I/O is serialized under a separate lock, never respCache.mu. This also
// prevents eviction from closing a file while a bounded read/write is active.
// Only the small index stays in RAM; file-backed requests keep no body copy.
type siwcHistorySpillCache struct {
	mu sync.Mutex
	// Published keys let ordinary memory/shared-cache lookups bypass disk I/O.
	// Values contain no history; entries and file lifetimes remain under mu.
	keys                     sync.Map
	entries                  map[string]*siwcHistorySpillEntry
	blocks                   map[spillBlockKey]*spillBlock
	anchors                  map[spillScope]map[[32]byte]*spillBlock
	deduplicate              bool
	adaptive                 *spillReuseHints
	lru                      list.List
	bytes                    int64
	maxBytes                 int64
	maxEntries               int
	writes, reads, evictions uint64
	writtenBytes, readBytes  uint64
}

var siwcHistorySpill = newHistorySpillCache(os.Getenv("CODEX_SW_HISTORY_SPILL_DEDUP"))

func newHistorySpillCache(mode string) siwcHistorySpillCache {
	var hints *spillReuseHints
	if mode == "" || mode == "auto" {
		hints = new(spillReuseHints)
	}
	return siwcHistorySpillCache{maxBytes: int64(database.DefaultSIWCHistorySpillMaxMiB) << 20, maxEntries: spillEntryLimit(), deduplicate: mode == "1", adaptive: hints}
}

// Uses the same lock as file reads/writes: no active reader loses its file.
// The byte budget is disk capacity, with no eager file or heap allocation.
func (s *siwcHistorySpillCache) setMaxBytes(limit int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxBytes = limit
	if limit == 0 && s.adaptive != nil {
		clear(s.adaptive[:])
	}
	s.cleanupLocked(time.Now())
	for s.bytes > s.maxBytes && s.lru.Len() > 0 {
		s.removeLocked(s.lru.Back().Value.(*siwcHistorySpillEntry))
		s.evictions++
	}
}

func (s *siwcHistorySpillCache) removeLocked(entry *siwcHistorySpillEntry) {
	s.keys.Delete(entry.key)
	delete(s.entries, entry.key)
	s.lru.Remove(entry.element)
	if entry.storage != nil {
		s.bytes -= entry.storage.size
		_ = entry.storage.Close()
	}
	for _, b := range entry.blocks {
		s.releaseBlock(b)
	}
}

func (s *siwcHistorySpillCache) cleanupLocked(now time.Time) {
	for _, entry := range s.entries {
		if !now.Before(entry.expiresAt) {
			s.removeLocked(entry)
		}
	}
}

func (s *siwcHistorySpillCache) cleanup(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupLocked(now)
}

func (s *siwcHistorySpillCache) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.adaptive != nil {
		clear(s.adaptive[:])
	}
	for _, entry := range s.entries {
		s.removeLocked(entry)
	}
}

func (s *siwcHistorySpillCache) put(key string, items []json.RawMessage, config responseCacheConfig) error {
	logical := responseContextLogicalBytes(items)
	wireBytes := logical + 8*int64(len(items)+1)
	if len(items) == 0 || len(items) > siwcHistoryMaxItems+1 || logical > config.reconstructMaxBytes || config.ttl <= 0 {
		return errContinuousRetryReplayLimitExceeded
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if wireBytes > s.maxBytes || s.maxEntries <= 0 {
		return errContinuousRetryReplayLimitExceeded
	}
	s.cleanupLocked(time.Now())
	if old := s.entries[key]; old != nil {
		s.removeLocked(old)
	}
	for s.bytes+wireBytes > s.maxBytes || len(s.entries) >= s.maxEntries {
		s.removeLocked(s.lru.Back().Value.(*siwcHistorySpillEntry))
		s.evictions++
	}
	// Reuse the existing private spill primitive (0600; unlinked while open on
	// Unix, removed on Close elsewhere). Zero memory limit forces file backing.
	storage := newContinuousRetryReplayWithLimits(0, wireBytes)
	if err := writeSIWCHistorySpill(storage, items); err != nil {
		_ = storage.Close()
		return err
	}
	entry := &siwcHistorySpillEntry{key: key, storage: storage, bytes: logical, items: len(items), expiresAt: time.Now().Add(config.ttl)}
	entry.element = s.lru.PushFront(entry)
	if s.entries == nil {
		s.entries = make(map[string]*siwcHistorySpillEntry)
	}
	s.entries[key] = entry
	s.bytes += storage.size
	s.writes++
	s.writtenBytes += uint64(storage.size)
	s.keys.Store(key, struct{}{})
	return nil
}

func writeSIWCHistorySpill(storage io.Writer, items []json.RawMessage) error {
	// Coalesce the length prefixes and small items instead of issuing two
	// file writes per history item. Large items go directly through the writer.
	return writeSpillItems(bufio.NewWriterSize(storage, 32<<10), items)
}

func writeSpillItems(writer *bufio.Writer, items []json.RawMessage) error {
	var prefix [8]byte
	binary.LittleEndian.PutUint64(prefix[:], uint64(len(items)))
	if _, err := writer.Write(prefix[:]); err != nil {
		return err
	}
	for _, item := range items {
		binary.LittleEndian.PutUint64(prefix[:], uint64(len(item)))
		if _, err := writer.Write(prefix[:]); err != nil {
			return err
		}
		if _, err := writer.Write(item); err != nil {
			return err
		}
	}
	return writer.Flush()
}

func (s *siwcHistorySpillCache) get(key string, config responseCacheConfig) ([]json.RawMessage, string) {
	return s.readForRequest(key, config, nil, false)
}

func (s *siwcHistorySpillCache) readForRequest(key string, config responseCacheConfig, probe *siwcSpillProbe, checkingMetadata bool) ([]json.RawMessage, string) {
	if _, exists := s.keys.Load(key); !exists {
		return nil, "miss"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.entries[key]
	if entry == nil {
		return nil, "miss"
	}
	if !time.Now().Before(entry.expiresAt) {
		s.removeLocked(entry)
		return nil, "expired"
	}
	if entry.bytes > config.reconstructMaxBytes || config.maxBytes <= 0 || config.maxEntries <= 0 {
		s.removeLocked(entry)
		return nil, "reconstruction_limit"
	}
	// Published entries are immutable. Recheck identity, expiry and current
	// limits under the file lock even on a hit. Only a metadata check can
	// publish. The first consumer takes sole ownership of the item buffers.
	if probe != nil {
		if prior := probe.read.Value(); prior != nil && prior.entry == entry {
			if !checkingMetadata {
				probe.read = weak.Pointer[siwcSpillRead]{}
			}
			s.lru.MoveToFront(entry.element)
			return prior.items, "hit"
		}
	}
	items, read, err := readSpillEntry(entry)
	if err != nil {
		s.removeLocked(entry)
		return nil, "storage_error"
	}
	s.lru.MoveToFront(entry.element)
	s.reads++
	s.readBytes += read
	if probe != nil && checkingMetadata {
		probe.read = weak.Make(&siwcSpillRead{entry: entry, items: items})
	}
	return items, "hit"
}

func decodeSpillItems(reader *bufio.Reader, count int, logical int64) ([]json.RawMessage, error) {
	var prefix [8]byte
	_, err := io.ReadFull(reader, prefix[:])
	if err != nil || binary.LittleEndian.Uint64(prefix[:]) != uint64(count) {
		return nil, io.ErrUnexpectedEOF
	}
	items := make([]json.RawMessage, 0, count)
	remaining := logical
	for range count {
		_, err = io.ReadFull(reader, prefix[:])
		n := binary.LittleEndian.Uint64(prefix[:])
		if err != nil || n == 0 || n > uint64(remaining) {
			return nil, io.ErrUnexpectedEOF
		}
		item := make(json.RawMessage, int(n))
		if _, err = io.ReadFull(reader, item); err != nil || !validRequestJSON(item) {
			return nil, io.ErrUnexpectedEOF
		}
		items = append(items, item)
		remaining -= int64(n)
	}
	if remaining != 0 {
		return nil, io.ErrUnexpectedEOF
	}
	return items, nil
}
