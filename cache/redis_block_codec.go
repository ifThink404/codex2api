package cache

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"github.com/klauspost/compress/s2"
	"golang.org/x/sync/semaphore"
)

// Stock v2 logical digests, TTLs and budget accounting remain authoritative.
// The marker cannot start a raw JSON item. Packed small-item blobs stay raw.
const redisBlockMarker = "\x00C2S1:"
const redisCodecMaxBlock = 16 << 20

var redisCodecSlots = make(chan struct{}, 2)

// Encoded buffers may outlive the encoder while Redis commits. Limit their
// total backing allocations and fall back immediately under pressure.
var redisEncodeMemory = semaphore.NewWeighted(32 << 20)
var redisDecodeExtraMemory = semaphore.NewWeighted(32 << 20)

type RedisBlockEncoding struct {
	Enabled   bool `json:"enabled"`
	MinKiB    int  `json:"min_kib"`
	MinSaving int  `json:"min_saving_percent"`
}

func deploymentInt(name string, fallback, minVal, maxVal int) int {
	n, err := strconv.Atoi(os.Getenv(name))
	if err != nil || n < minVal || n > maxVal {
		return fallback
	}
	return n
}
func deploymentBlockEncoding() RedisBlockEncoding {
	return RedisBlockEncoding{Enabled: os.Getenv("CODEX_RESPONSE_CACHE_BLOCK_COMPRESSION") == "1", MinKiB: deploymentInt("CODEX_RESPONSE_CACHE_BLOCK_MIN_KIB", 128, 8, redisCodecMaxBlock>>10), MinSaving: deploymentInt("CODEX_RESPONSE_CACHE_BLOCK_MIN_SAVING_PERCENT", 15, 1, 95)}
}

func (c RedisBlockEncoding) encode(body []byte) []byte {
	if !c.Enabled || len(body) < c.MinKiB<<10 || len(body) > redisCodecMaxBlock {
		return body
	}
	select {
	case redisCodecSlots <- struct{}{}:
		defer func() { <-redisCodecSlots }()
	default:
		return body
	}
	prefix := strconv.AppendInt([]byte(redisBlockMarker), int64(len(body)), 10)
	prefix = append(prefix, ':')
	buf := make([]byte, len(prefix)+s2.MaxEncodedLen(len(body)))
	copy(buf, prefix)
	compressed := s2.EncodeSnappy(buf[len(prefix):], body)
	size := len(prefix) + len(compressed)
	if size*100 > len(body)*(100-c.MinSaving) {
		return body
	}
	return buf[:size]
}

// Check both lengths before allocating. The original SHA-256 is checked by
// the caller after decoding. Raw blocks keep the existing zero-copy path.
func decodeRedisBlock(wire []byte, expected int64) (json.RawMessage, error) {
	if int64(len(wire)) == expected {
		return wire, nil
	}
	if len(wire) == 0 || int64(len(wire)) >= expected || expected > redisCodecMaxBlock || !bytes.HasPrefix(wire, []byte(redisBlockMarker)) {
		return nil, fmt.Errorf("invalid block length")
	}
	prefix := strconv.AppendInt([]byte(redisBlockMarker), expected, 10)
	prefix = append(prefix, ':')
	encoded, ok := bytes.CutPrefix(wire, prefix)
	if !ok {
		return nil, fmt.Errorf("invalid block header")
	}
	n, err := s2.DecodedLen(encoded)
	if err != nil || int64(n) != expected {
		return nil, fmt.Errorf("invalid decoded length")
	}
	return s2.Decode(nil, encoded)
}
