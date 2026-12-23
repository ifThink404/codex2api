package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/klauspost/compress/s2"
	"github.com/redis/go-redis/v9"
)

const (
	sharedContextPrefix      = "codex:response:v2:"
	sharedContextIndex       = sharedContextPrefix + "expires"
	sharedContextSizes       = sharedContextPrefix + "sizes"
	sharedContextConfigKey   = sharedContextPrefix + "config"
	sharedContextInlineBytes = 512
	sharedContextSmallBytes  = 8 << 10
	sharedContextPackBytes   = 32 << 10
	sharedContextMaxManifest = 16 << 20
	sharedContextMaxItems    = 8193
	sharedContextMaxLogical  = int64(512 << 20)
)

//go:embed redis_response_context_common.lua
var sharedContextCommonLua string

//go:embed redis_response_context_commit.lua
var sharedContextCommitLua string

var sharedContextCommit = redis.NewScript(sharedContextCommonLua + sharedContextCommitLua)
var sharedContextCleanup = redis.NewScript(sharedContextCommonLua + `
return {used, redis.call('ZCARD', KEYS[1]), #expired}
`)
var sharedContextConfigure = redis.NewScript(`
local old = tonumber(redis.call('HGET', KEYS[1], 'generation')) or 0
if tonumber(ARGV[1]) > old then
  redis.call('HSET', KEYS[1], 'generation', ARGV[1], 'limit', ARGV[2], 'entry', ARGV[3], 'format', ARGV[4])
end
return redis.call('HMGET', KEYS[1], 'generation', 'limit', 'entry', 'format')
`)
var sharedContextProbe = redis.NewScript(`
local missing = {}
for i, key in ipairs(KEYS) do
  if redis.call('EXISTS', key) == 0 then table.insert(missing, i) end
end
return missing
`)
var sharedContextLegacyWrite = redis.NewScript(`
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
redis.call('DEL', KEYS[2])
return 1
`)

type sharedContextItem struct {
	Count      int64  `json:"c,omitempty"`
	BlockBytes int64  `json:"b,omitempty"`
	Inline     string `json:"i,omitempty"`
	Hash       string `json:"h,omitempty"`
	Bytes      int64  `json:"n,omitempty"`
}

type sharedContextManifest struct {
	Count   int                 `json:"count,omitempty"`
	Record  string              `json:"r"`
	Version int                 `json:"v"`
	Scope   string              `json:"s"`
	Bytes   int64               `json:"n"`
	Items   []sharedContextItem `json:"items"`
}

type sharedContextBlock struct {
	parts []json.RawMessage
	bytes int
	key   string
	body  json.RawMessage
}

type redisSharedContextState struct {
	// Hints only skip an EXISTS preflight. The atomic Redis commit always
	// checks every owner-scoped key, including after expiry or a restart.
	recentBlocks   [4096]atomic.Uint64
	lastWriteError atomic.Pointer[string]
	config         atomic.Pointer[SharedResponseCacheConfig]
	snapshot       atomic.Pointer[SharedResponseCacheStats]
	writes         atomic.Uint64
	logical        atomic.Uint64
	uploaded       atomic.Uint64
	reused         atomic.Uint64
	newLogical     atomic.Uint64
	newStored      atomic.Uint64
	rejected       atomic.Uint64
	writeErrors    atomic.Uint64
	synced         atomic.Int64
	syncMu         sync.Mutex
	lifeMu         sync.Mutex
	cancel         context.CancelFunc
	done           chan struct{}
	closed         bool
}

var sharedContextHintSeed = maphash.MakeSeed()

func sharedManifestKey(key string) string {
	return runtimeHashKey(sharedContextPrefix+"manifest:", key)
}

func (tc *redisTokenCache) sharedConfig() SharedResponseCacheConfig {
	if cfg := tc.shared.config.Load(); cfg != nil {
		return *cfg
	}
	return SharedResponseCacheConfig{Format: ResponseContextFormatLegacy, MaxEntryBytes: 64 << 20, Generation: 1}
}

// Configure is non-blocking: the proxy may call it while holding its small
// configuration lock. Redis synchronization and cleanup happen outside it.
func (tc *redisTokenCache) ConfigureSharedResponseCache(cfg SharedResponseCacheConfig) {
	if cfg.Format == "" {
		cfg.Format = ResponseContextFormatLegacy
	}
	if cfg.MaxEntryBytes <= 0 {
		cfg.MaxEntryBytes = 64 << 20
	}
	if cfg.Generation <= 0 {
		cfg.Generation = 1
	}
	tc.shared.config.Store(&cfg)
	tc.shared.lifeMu.Lock()
	defer tc.shared.lifeMu.Unlock()
	if tc.shared.closed || tc.shared.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	tc.shared.cancel, tc.shared.done = cancel, make(chan struct{})
	go func() {
		defer close(tc.shared.done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			tc.refreshSharedContextStats(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (tc *redisTokenCache) closeSharedContext() {
	tc.shared.lifeMu.Lock()
	tc.shared.closed = true
	cancel, done := tc.shared.cancel, tc.shared.done
	tc.shared.lifeMu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (tc *redisTokenCache) SharedResponseCacheStats() SharedResponseCacheStats {
	var stats SharedResponseCacheStats
	if current := tc.shared.snapshot.Load(); current != nil {
		stats = *current
	}
	stats.ReadInFlight, stats.ReadWaiting = tc.responseReads.active.Load(), tc.responseReads.waiting.Load()
	stats.WriteInFlight, stats.WriteWaiting = tc.responseWrites.active.Load(), tc.responseWrites.waiting.Load()
	stats.IOReservedBytes = tc.responseReads.reserved.Load() + tc.responseWrites.reserved.Load()
	stats.ReadParallelLimit, stats.WriteParallelLimit = tc.responseReads.limit(), tc.responseWrites.limit()
	stats.IOPayloadBudgetBytes = responseContextIOPayloadBudget
	stats.Writes = tc.shared.writes.Load()
	stats.LogicalBytes = tc.shared.logical.Load()
	stats.UploadedBytes = tc.shared.uploaded.Load()
	stats.ReusedBytes = tc.shared.reused.Load()
	stats.NewBlockLogicalBytes = tc.shared.newLogical.Load()
	stats.NewBlockStoredBytes = tc.shared.newStored.Load()
	stats.BudgetRejections = tc.shared.rejected.Load()
	stats.WriteErrors = tc.shared.writeErrors.Load()
	if err := tc.shared.lastWriteError.Load(); err != nil {
		stats.LastWriteError = *err
	}
	return stats
}

func (tc *redisTokenCache) syncSharedContextConfig(ctx context.Context, cfg SharedResponseCacheConfig) error {
	if tc.shared.synced.Load() >= cfg.Generation {
		return nil
	}
	tc.shared.syncMu.Lock()
	defer tc.shared.syncMu.Unlock()
	if tc.shared.synced.Load() >= cfg.Generation {
		return nil
	}
	_, err := sharedContextConfigure.Run(ctx, tc.client, []string{sharedContextConfigKey}, cfg.Generation, cfg.MaxBytes, cfg.MaxEntryBytes, cfg.Format).Result()
	if err == nil {
		tc.shared.synced.Store(cfg.Generation)
	}
	return err
}

func (tc *redisTokenCache) refreshSharedContextStats(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, 750*time.Millisecond)
	defer cancel()
	cfg := tc.sharedConfig()
	stats := tc.SharedResponseCacheStats()
	if err := tc.syncSharedContextConfig(ctx, cfg); err != nil {
		// Admin diagnostics retain the cause, with configured credentials removed.
		stats.LastSyncError = tc.sharedDiagnostic(err)
		tc.shared.snapshot.Store(&stats)
		return
	}
	values, err := sharedContextCleanup.Run(ctx, tc.client, []string{sharedContextIndex, sharedContextSizes}).Slice()
	// Catch up after traffic stops or a gateway restarts without one unbounded
	// script blocking Redis. At most 512 keys per tick, and respect the deadline.
	for batch := 1; batch < 8 && err == nil && len(values) == 3 && sharedInteger(values[2]) == 64; batch++ {
		values, err = sharedContextCleanup.Run(ctx, tc.client, []string{sharedContextIndex, sharedContextSizes}).Slice()
	}
	if err != nil || len(values) != 3 {
		stats.LastSyncError = tc.sharedDiagnostic(err)
		tc.shared.snapshot.Store(&stats)
		return
	}
	settings, err := tc.client.HMGet(ctx, sharedContextConfigKey, "generation", "limit", "format").Result()
	if err != nil {
		stats.LastSyncError = tc.sharedDiagnostic(err)
		tc.shared.snapshot.Store(&stats)
		return
	}
	stats.AccountedBytes, stats.Keys = sharedInteger(values[0]), sharedInteger(values[1])
	if settings[0] == nil {
		tc.shared.synced.Store(0)
	}
	stats.Generation, stats.MaxBytes = sharedInteger(settings[0]), sharedInteger(settings[1])
	stats.Format, _ = settings[2].(string)
	stats.LastSyncAt, stats.LastSyncError = time.Now().UTC().Format(time.RFC3339Nano), ""
	tc.shared.snapshot.Store(&stats)
}

func sharedInteger(value any) int64 {
	switch v := value.(type) {
	case int64:
		return v
	case string:
		n, _ := strconv.ParseInt(v, 10, 64)
		return n
	default:
		return 0
	}
}

func prepareSharedContext(key string, prepared PreparedResponseContext, maxBytes int64) ([]byte, []sharedContextBlock, int64, error) {
	if len(prepared.Items) > sharedContextMaxItems {
		return nil, nil, 0, ErrResponseContextTooLarge
	}
	items := prepared.Items
	var err error
	if !prepared.Normalized {
		items, err = NormalizeResponseContextItems(items)
		if err != nil {
			return nil, nil, 0, err
		}
		prepared.Hashes = nil
	}
	var logical int64
	for _, item := range items {
		logical += int64(len(item))
	}
	if logical > maxBytes || logical > sharedContextMaxLogical {
		return nil, nil, logical, ErrResponseContextTooLarge
	}
	scope := prepared.Scope
	if scope == "" {
		scope = key
	} // Unknown callers get response-local sharing, never cross-owner sharing.
	scopeHash := sha256.Sum256([]byte(scope))
	manifest := sharedContextManifest{Count: len(items), Record: runtimeHashKey("", key), Version: 2, Scope: hex.EncodeToString(scopeHash[:]), Bytes: logical, Items: make([]sharedContextItem, 0, len(items))}
	blocks := make([]sharedContextBlock, 0)
	seen := make(map[string]struct{})
	packStop := len(items)

	for i := 0; i < len(items); {
		item := items[i]
		// A long history of small tool results must not turn one write into
		// thousands of Redis operations. Stable 32 KiB runs share a block;
		// length frames retain each original item's exact bytes and order.
		// Keep a short first item inline (e.g. changing response metadata),
		// so it cannot invalidate the stable history prefix on every turn.

		if i < packStop && len(items) > 64 && logical > sharedContextSmallBytes && len(item) < sharedContextPackBytes && (i > 0 || len(item) >= sharedContextInlineBytes) {
			end, total := i, 0
			for end < len(items) && len(items[end]) < sharedContextPackBytes && total+len(items[end])+4 <= sharedContextPackBytes {
				total += len(items[end]) + 4
				end++
			}
			// Leave an incomplete tail as individual items. Appending a small
			// message must not upload a new 32 KiB tail on every request.
			if end == len(items) && total < sharedContextPackBytes {
				packStop = i
			}
			if end-i >= 2 && i < packStop {
				hash := sha256.New()
				var frame [4]byte
				for _, part := range items[i:end] {
					binary.BigEndian.PutUint32(frame[:], uint32(len(part)))
					_, _ = hash.Write(frame[:])
					_, _ = hash.Write(part)
				}
				digest := hex.EncodeToString(hash.Sum(nil))
				count := end - i
				// One ordered reference per block, not one 64-byte hash per
				// message. Length frames retain every boundary and duplicate.
				manifest.Items = append(manifest.Items, sharedContextItem{Hash: digest, Bytes: int64(total - 4*count), Count: int64(count), BlockBytes: int64(total)})
				if _, ok := seen[digest]; !ok {
					blocks = append(blocks, sharedContextBlock{key: sharedContextPrefix + "blob:" + manifest.Scope + ":" + digest, parts: items[i:end], bytes: total})
					seen[digest] = struct{}{}
				}
				i = end
				continue
			}
		}
		if (logical <= sharedContextSmallBytes || len(item) < sharedContextInlineBytes) && utf8.Valid(item) {
			manifest.Items = append(manifest.Items, sharedContextItem{Inline: string(item)})
		} else {
			var hash [sha256.Size]byte
			if len(prepared.Hashes) == len(items) {
				hash = prepared.Hashes[i]
			} else {
				hash = sha256.Sum256(item)
			}
			digest := hex.EncodeToString(hash[:])
			manifest.Items = append(manifest.Items, sharedContextItem{Hash: digest, Bytes: int64(len(item))})
			if _, ok := seen[digest]; !ok {
				blocks = append(blocks, sharedContextBlock{key: sharedContextPrefix + "blob:" + manifest.Scope + ":" + digest, body: item})
				seen[digest] = struct{}{}
			}
		}
		i++
	}
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	err = encoder.Encode(manifest)
	encoded := bytes.TrimSuffix(output.Bytes(), []byte("\n"))
	if len(encoded) > sharedContextMaxManifest {
		return nil, nil, logical, ErrResponseContextTooLarge
	}
	return encoded, blocks, logical, err
}

func (tc *redisTokenCache) SetPreparedResponseContext(ctx context.Context, key string, prepared PreparedResponseContext, ttl time.Duration) (err error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if ttl < time.Millisecond {
		ttl = time.Millisecond
	}
	cfg := tc.sharedConfig()
	defer func() {
		if cfg.Format != ResponseContextFormatShared {
			return
		}
		if errors.Is(err, ErrResponseContextBudget) {
			tc.shared.rejected.Add(1)
		} else if err != nil {
			tc.shared.writeErrors.Add(1)
			cause := tc.sharedDiagnostic(err)
			tc.shared.lastWriteError.Store(&cause)
		}
	}()
	leave, err := tc.responseWrites.enter(ctx)
	if err != nil {
		return err
	}
	defer leave()
	var payloadBytes int64
	for _, item := range prepared.Items {
		payloadBytes += int64(len(item))
		if payloadBytes >= responseContextIOPayloadBudget {
			break
		}
	}
	if cfg.Format != ResponseContextFormatShared {
		payloadBytes *= 6
	}
	release, err := tc.responseWrites.reserve(ctx, payloadBytes)
	if err != nil {
		return err
	}
	defer release()
	if cfg.Format != ResponseContextFormatShared {
		return tc.setLegacyPreparedResponseContext(ctx, key, prepared.Items, ttl, prepared.Normalized)
	}
	encoded, blocks, logical, err := prepareSharedContext(key, prepared, cfg.MaxEntryBytes)
	if err != nil {
		return err
	}
	if err = tc.syncSharedContextConfig(ctx, cfg); err != nil {
		return err
	}
	keys := []string{sharedContextIndex, sharedContextSizes, sharedContextConfigKey, sharedManifestKey(key), responseContextKey(key)}
	for _, block := range blocks {
		keys = append(keys, block.key)
	}
	hints := make([]uint64, len(blocks))
	var probeKeys []string
	var probeIndices []int
	for i, block := range blocks {
		hint := maphash.String(sharedContextHintSeed, block.key) | (1 << 63)
		hints[i] = hint
		// A bounded shared cache checks the live budget in the atomic
		// script before asking this writer to upload any missing bodies.
		if cfg.MaxBytes == 0 && tc.shared.recentBlocks[hint%uint64(len(tc.shared.recentBlocks))].Load() != hint {
			probeKeys = append(probeKeys, block.key)
			probeIndices = append(probeIndices, i)
		}
	}
	missing := make([]bool, len(blocks))
	if len(probeKeys) > 0 {
		values, probeErr := sharedContextProbe.Run(ctx, tc.client, probeKeys).Slice()
		if probeErr != nil {
			return probeErr
		}
		for _, value := range values {
			missing[probeIndices[int(sharedInteger(value))-1]] = true
		}
	}
	var uploaded uint64
	packed := make([][]byte, len(blocks))
	var encodedBlocks [][]byte
	var encodingReservation int64
	if tc.blockEncoding.Enabled {
		encodedBlocks = make([][]byte, len(blocks))
		defer func() {
			if encodingReservation > 0 {
				redisEncodeMemory.Release(encodingReservation)
			}
		}()
	}
	attempts := 3
	if len(probeKeys) < len(blocks) {
		// One payload-free preflight can replace the original EXISTS probe.
		// Keep the same retry allowance for configuration and expiry races.
		attempts++
	}
	for attempt := 0; attempt < attempts; attempt++ {
		args := []any{ttl.Milliseconds(), encoded, logical}
		uploaded += uint64(len(encoded))
		for i, block := range blocks {
			var body []byte
			if missing[i] {
				if block.parts == nil {
					body = block.body
					if encodedBlocks != nil {
						if encodedBlocks[i] == nil {
							encodedBlocks[i] = body
							if len(body) >= tc.blockEncoding.MinKiB<<10 && len(body) <= redisCodecMaxBlock {
								weight := int64(s2.MaxEncodedLen(len(body)) + 64)
								if redisEncodeMemory.TryAcquire(weight) {
									encodedBlocks[i] = tc.blockEncoding.encode(body)
									if len(encodedBlocks[i]) < len(body) {
										encodingReservation += weight
									} else {
										redisEncodeMemory.Release(weight)
									}
								}
							}
						}
						body = encodedBlocks[i]
					}
				} else {
					if packed[i] == nil {
						packed[i] = make([]byte, 0, block.bytes)
						var frame [4]byte
						for _, part := range block.parts {
							binary.BigEndian.PutUint32(frame[:], uint32(len(part)))
							packed[i] = append(packed[i], frame[:]...)
							packed[i] = append(packed[i], part...)
						}
					}
					body = packed[i]
				}
				uploaded += uint64(len(body))
			}
			size := len(block.body)
			if block.parts != nil {
				size = block.bytes
			}
			args = append(args, size, body)
		}
		values, commitErr := sharedContextCommit.Run(ctx, tc.client, keys, args...).Slice()
		if commitErr != nil {
			return commitErr
		}
		if len(values) == 0 {
			return errors.New("shared response cache returned an invalid commit result")
		}
		switch sharedInteger(values[0]) {
		case 0:
			for _, hint := range hints {
				tc.shared.recentBlocks[hint%uint64(len(tc.shared.recentBlocks))].Store(hint)
			}
			tc.shared.writes.Add(1)
			if len(values) > 4 {
				tc.shared.newLogical.Add(uint64(sharedInteger(values[3])))
				tc.shared.newStored.Add(uint64(sharedInteger(values[4])))
			}
			tc.shared.logical.Add(uint64(logical))
			tc.shared.uploaded.Add(uploaded)
			if len(values) > 2 {
				tc.shared.reused.Add(uint64(sharedInteger(values[2])))
			}
			return nil
		case 1:
			// A block expired between probe and publication. Retry with its
			// original immutable body; nothing was published by this attempt.
			for _, value := range values[1:] {
				missing[int(sharedInteger(value))-1] = true
			}
		case 2:
			return ErrResponseContextBudget
		case 3:
			return ErrResponseContextTooLarge
		case 4:
			tc.shared.synced.Store(0)
			if err := tc.syncSharedContextConfig(ctx, cfg); err != nil {
				return err
			}
		case 5:
			return tc.setLegacyPreparedResponseContext(ctx, key, prepared.Items, ttl, prepared.Normalized)
		default:
			return errors.New("shared response cache returned an invalid commit status")
		}
	}
	return errors.New("shared response cache changed during publication")
}

func validSharedDigest(digest string) bool {
	if len(digest) != sha256.Size*2 {
		return false
	}
	for _, c := range digest {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (tc *redisTokenCache) decodeSharedResponseContext(ctx context.Context, key string, data []byte, limits ResponseContextReadLimits) (ResponseContextReadResult, error) {
	bound := int64(sharedContextMaxManifest)
	if limits.WireBytes < bound {
		bound = limits.WireBytes
	}
	if int64(len(data)) > bound {
		return ResponseContextReadResult{Status: ResponseContextReadTooLarge}, nil
	}
	var manifest sharedContextManifest
	if json.Unmarshal(data, &manifest) != nil || manifest.Version != 2 || manifest.Record != runtimeHashKey("", key) || !validSharedDigest(manifest.Scope) {
		return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
	}
	if len(manifest.Items) > limits.Items || manifest.Count > limits.Items || manifest.Count < 0 || manifest.Bytes > limits.LogicalBytes || manifest.Bytes < 0 {
		return ResponseContextReadResult{Status: ResponseContextReadTooLarge}, nil
	}
	inlines := make([]json.RawMessage, len(manifest.Items))
	commands := make(map[string]*redis.StringCmd)
	sizes := make(map[string]int64)
	pipe := tc.client.Pipeline()
	var logical, uniqueBytes int64
	count := 0
	for i, item := range manifest.Items {
		if len(item.Inline) > 0 {
			if item.Hash != "" || item.Bytes != 0 || item.Count != 0 || item.BlockBytes != 0 {
				return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
			}
			normalized, normalizeErr := NormalizeResponseContextItems([]json.RawMessage{json.RawMessage(item.Inline)})
			if normalizeErr != nil {
				return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
			}
			inlines[i] = normalized[0]
			logical += int64(len(inlines[i]))
			count++

		} else {
			size := item.BlockBytes
			if size == 0 {
				size = item.Bytes
			}
			if !validSharedDigest(item.Hash) || item.Bytes <= 0 || size <= 0 || item.Count < 0 || item.Count > int64(limits.Items) || item.Count == 1 || (item.Count == 0 && item.BlockBytes != 0) || (item.Count > 0 && (size != item.Bytes+4*item.Count || size > sharedContextPackBytes)) {
				return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
			}
			logical += item.Bytes
			if item.Count == 0 {
				count++
			} else {
				count += int(item.Count)
			}
			if previous, ok := sizes[item.Hash]; ok && previous != size {
				return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
			}
			if commands[item.Hash] == nil {
				uniqueBytes += size
				if uniqueBytes > limits.LogicalBytes+int64(limits.Items)*4 {
					return ResponseContextReadResult{Status: ResponseContextReadTooLarge}, nil
				}
				blobKey := sharedContextPrefix + "blob:" + manifest.Scope + ":" + item.Hash
				commands[item.Hash] = pipe.GetRange(ctx, blobKey, 0, size)
				sizes[item.Hash] = size
			}
		}
		if logical > limits.LogicalBytes || count > limits.Items {
			return ResponseContextReadResult{Status: ResponseContextReadTooLarge}, nil
		}
	}
	if logical != manifest.Bytes || manifest.Count > 0 && count != manifest.Count {
		return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
	}
	// Shared items borrow the downloaded immutable block bytes. Unlike the
	// legacy JSON decoder, this path does not allocate a second full payload.
	release, err := tc.responseReads.reserve(ctx, uniqueBytes+int64(len(data)))
	if err != nil {
		return ResponseContextReadResult{}, err
	}
	defer release()
	if len(commands) > 0 {
		if _, err := pipe.Exec(ctx); err != nil {
			return ResponseContextReadResult{}, err
		}
	}
	bodies := make(map[string]json.RawMessage, len(commands))
	for hash, cmd := range commands {
		body, err := cmd.Bytes()
		if err != nil {
			return ResponseContextReadResult{}, err
		}
		// Release the downloaded backing store once ownership passes to the
		// immutable item slice or the bounded decoder.
		cmd.SetVal("")
		if int64(len(body)) != sizes[hash] {
			weight := int64(len(body))
			if weight <= 0 || weight > redisCodecMaxBlock || weight >= sizes[hash] {
				return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
			}
			if err = redisDecodeExtraMemory.Acquire(ctx, weight); err != nil {
				return ResponseContextReadResult{}, err
			}
			body, err = decodeRedisBlock(body, sizes[hash])
			redisDecodeExtraMemory.Release(weight)
		}
		if err != nil {
			return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
		}
		digest := sha256.Sum256(body)
		if hex.EncodeToString(digest[:]) != hash {
			return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
		}
		bodies[hash] = body
	}

	items := make([]json.RawMessage, 0, count)
	decoded := make(map[string][]json.RawMessage)
	for i, item := range manifest.Items {
		if item.Hash == "" {
			items = append(items, inlines[i])
			continue
		}
		parts, ok := decoded[item.Hash]
		if !ok {
			body := bodies[item.Hash]
			if item.Count == 0 {
				if !json.Valid(body) {
					return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
				}
				parts = []json.RawMessage{body}
			} else {
				pos := 0
				parts = make([]json.RawMessage, 0, int(item.Count))
				for j := int64(0); j < item.Count; j++ {
					if len(body)-pos < 4 {
						return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
					}
					size := int64(binary.BigEndian.Uint32(body[pos : pos+4]))
					pos += 4
					if size <= 0 || size > int64(len(body)-pos) {
						return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
					}
					raw := body[pos : pos+int(size)]
					if !json.Valid(raw) {
						return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
					}
					parts = append(parts, raw)
					pos += int(size)
				}
				if pos != len(body) {
					return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
				}
			}
			decoded[item.Hash] = parts
		}
		expected := int(item.Count)
		if expected == 0 {
			expected = 1
		}
		if len(parts) != expected {
			return ResponseContextReadResult{Status: ResponseContextReadCorrupt}, nil
		}
		items = append(items, parts...)
	}
	if len(items) == 0 {
		return ResponseContextReadResult{Status: ResponseContextReadMiss}, nil
	}
	return ResponseContextReadResult{Status: ResponseContextReadFound, Items: items}, nil
}

func (tc *redisTokenCache) GetResponseContextWithLimits(ctx context.Context, key string, limits ResponseContextReadLimits) (ResponseContextReadResult, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return ResponseContextReadResult{Status: ResponseContextReadMiss}, nil
	}
	leave, err := tc.responseReads.enter(ctx)
	if err != nil {
		return ResponseContextReadResult{}, err
	}
	defer leave()
	if limits.LogicalBytes > sharedContextMaxLogical {
		limits.LogicalBytes = sharedContextMaxLogical
	}
	if limits.LogicalBytes < 0 {
		limits.LogicalBytes = 0
	}
	if limits.WireBytes < 0 {
		limits.WireBytes = 0
	}
	if limits.Items <= 0 || limits.Items > sharedContextMaxItems {
		limits.Items = sharedContextMaxItems
	}
	var legacySize int64
	if tc.shared.config.Load() != nil {
		// Fetch the small v2 manifest and legacy size in one round trip. Keep
		// v2 precedence, including corruption; never download both bodies.
		pipe := tc.client.Pipeline()
		manifest := pipe.GetRange(ctx, sharedManifestKey(key), 0, min(int64(sharedContextMaxManifest), limits.WireBytes))
		legacy := pipe.StrLen(ctx, responseContextKey(key))
		_, _ = pipe.Exec(ctx)
		data, manifestErr := manifest.Bytes()
		if manifestErr != nil && manifestErr != redis.Nil {
			return ResponseContextReadResult{}, manifestErr
		}
		if len(data) > 0 {
			return tc.decodeSharedResponseContext(ctx, key, data, limits)
		}
		legacySize, err = legacy.Result()
	} else {
		legacySize, err = tc.client.StrLen(ctx, responseContextKey(key)).Result()
	}
	if err != nil && err != redis.Nil {
		return ResponseContextReadResult{}, err
	}
	result, err := tc.getLegacyResponseContextSized(ctx, key, limits.WireBytes, legacySize)
	if err != nil || result.Status != ResponseContextReadFound {
		return result, err
	}
	var logical int64
	for _, item := range result.Items {
		logical += int64(len(item))
	}
	if logical > limits.LogicalBytes {
		return ResponseContextReadResult{Status: ResponseContextReadTooLarge}, nil
	}
	return result, nil
}

func (tc *redisTokenCache) GetResponseContextBounded(ctx context.Context, key string, maxWireBytes int64) (ResponseContextReadResult, error) {
	return tc.GetResponseContextWithLimits(ctx, key, ResponseContextReadLimits{LogicalBytes: maxWireBytes, WireBytes: maxWireBytes, Items: sharedContextMaxItems})
}

var _ PreparedResponseContextWriter = (*redisTokenCache)(nil)
var _ LogicalResponseContextReader = (*redisTokenCache)(nil)
var _ SharedResponseCacheController = (*redisTokenCache)(nil)

// Avoid accepting a missing/corrupt v2 record as a successful partial replay.
func sharedResponseResultItems(result ResponseContextReadResult) ([]json.RawMessage, error) {
	switch result.Status {
	case ResponseContextReadMiss:
		return nil, nil
	case ResponseContextReadFound:
		return result.Items, nil
	default:
		return nil, fmt.Errorf("shared response context is unavailable (status %d)", result.Status)
	}
}

// Called only at error boundaries, never scans successful response bodies.
func (tc *redisTokenCache) sharedDiagnostic(err error) string {
	if err == nil {
		return "invalid shared cache accounting response"
	}
	value := err.Error()
	opts := tc.client.Options()
	for _, secret := range []string{opts.Password, opts.Username} {
		if secret != "" {
			value = strings.ReplaceAll(value, secret, "[redacted]")
		}
	}
	if len(value) > 1024 {
		value = value[:1024]
	}
	return value
}
