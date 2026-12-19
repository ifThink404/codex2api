package cache

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"
)

const (
	ResponseContextFormatLegacy = "legacy"
	ResponseContextFormatShared = "deduplicated"
)

var (
	ErrResponseContextBudget   = errors.New("shared response cache capacity exhausted")
	ErrResponseContextTooLarge = errors.New("shared response context exceeds reconstruction limit")
)

// PreparedResponseContext contains immutable, already normalized JSON. Hashes,
// when provided, must describe these exact bytes. It is an internal optimization
// contract, never a source of caller-supplied network digests or authorization.
type PreparedResponseContext struct {
	Scope      string
	Items      []json.RawMessage
	Hashes     [][sha256.Size]byte
	Normalized bool
}

type PreparedResponseContextWriter interface {
	SetPreparedResponseContext(context.Context, string, PreparedResponseContext, time.Duration) error
}

type ResponseContextReadLimits struct {
	LogicalBytes int64
	WireBytes    int64
	Items        int
}

type LogicalResponseContextReader interface {
	GetResponseContextWithLimits(context.Context, string, ResponseContextReadLimits) (ResponseContextReadResult, error)
}

type SharedResponseCacheConfig struct {
	Format        string
	MaxBytes      int64
	MaxEntryBytes int64
	Generation    int64
}

// AccountedBytes includes payload plus a conservative per-key/index allowance;
// it is a cluster-wide admission budget, not Redis RSS. Counters are local to
// this gateway; occupancy and the applied budget come from shared Redis state.
type SharedResponseCacheStats struct {
	NewBlockLogicalBytes uint64 `json:"new_block_logical_bytes"`
	NewBlockStoredBytes  uint64 `json:"new_block_stored_bytes"`

	ReadParallelLimit    int    `json:"read_parallel_limit"`
	WriteParallelLimit   int    `json:"write_parallel_limit"`
	IOPayloadBudgetBytes int64  `json:"io_payload_budget_bytes"`
	ReadInFlight         int64  `json:"read_in_flight"`
	ReadWaiting          int64  `json:"read_waiting"`
	WriteInFlight        int64  `json:"write_in_flight"`
	WriteWaiting         int64  `json:"write_waiting"`
	IOReservedBytes      int64  `json:"io_reserved_bytes"`
	LastWriteError       string `json:"last_write_error,omitempty"`
	Format               string `json:"format"`
	AccountedBytes       int64  `json:"accounted_bytes"`
	MaxBytes             int64  `json:"max_bytes"`
	Keys                 int64  `json:"keys"`
	Generation           int64  `json:"generation"`
	Writes               uint64 `json:"writes"`
	LogicalBytes         uint64 `json:"logical_bytes"`
	UploadedBytes        uint64 `json:"uploaded_bytes"`
	ReusedBytes          uint64 `json:"reused_bytes"`
	BudgetRejections     uint64 `json:"budget_rejections"`
	WriteErrors          uint64 `json:"write_errors"`
	LastSyncAt           string `json:"last_sync_at"`
	LastSyncError        string `json:"last_sync_error"`
}

type SharedResponseCacheController interface {
	ConfigureSharedResponseCache(SharedResponseCacheConfig)
	SharedResponseCacheStats() SharedResponseCacheStats
}
