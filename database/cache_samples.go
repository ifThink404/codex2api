package database

import (
	"context"
	"strings"
)

// CacheSamples keeps the denominators together. Historical rollups without
// sample counts are unclassified. Existing billing/traffic totals and the
// legacy all-request percentages are independent from these observations.
type CacheSamples struct {
	Requests   int64 `json:"requests"`
	Hits       int64 `json:"hits"`
	Input      int64 `json:"input_tokens"`
	Read       int64 `json:"read_tokens"`
	Unreported int64 `json:"unreported"`
}

func (s *CacheSamples) add(other CacheSamples) {
	s.Requests += other.Requests
	s.Hits += other.Hits
	s.Input += other.Input
	s.Read += other.Read
	s.Unreported += other.Unreported
}

// Classify once, outside the SQL hot path. Both detail and metering writers
// use the same nullable marker. Legacy and ineligible rows stay NULL. A
// positive-input request with a missing counter is false; an explicit zero
// is true and contributes to the denominator. No backfill or body scans.
var cacheReported, cacheNotReported = true, false

func cacheSampleReported(log *UsageLogInput) *bool {
	if log == nil || log.StatusCode < 200 || log.StatusCode >= 300 || log.Compact || log.IsRetryAttempt || strings.TrimSpace(log.InternalReason) != "" {
		return nil
	}
	for _, ep := range []string{log.Endpoint, log.InboundEndpoint} {
		switch ep {
		case "/v1/alpha/search", "/alpha/search", "/v1/responses/compact", "/responses/compact", "/backend-api/codex/responses/compact":
			return nil
		}
	}
	n := log.InputTokens
	if n <= 0 {
		n = log.PromptTokens
	}
	if n <= 0 {
		return nil
	}
	if log.CacheReadUnknown {
		return &cacheNotReported
	}
	if log.CachedTokens < 0 || log.CachedTokens > n {
		return nil
	}
	return &cacheReported
}

const cacheInputSQL = `(CASE WHEN input_tokens > 0 THEN input_tokens ELSE prompt_tokens END)`
const cacheSampleTotalsSQL = `COUNT(*) FILTER (WHERE cache_sample_reported),
 COUNT(*) FILTER (WHERE cache_sample_reported AND cached_tokens>0),
 COALESCE(SUM(` + cacheInputSQL + `) FILTER (WHERE cache_sample_reported),0),
 COALESCE(SUM(cached_tokens) FILTER (WHERE cache_sample_reported),0),
 COUNT(*) FILTER (WHERE NOT cache_sample_reported)`

const cacheArchiveColumns = `cache_sample_requests, cache_sample_hits, cache_sample_input, cache_sample_read, cache_sample_unreported`

func (db *DB) ensureArchiveCacheSamples(ctx context.Context) error {
	alter := "ALTER TABLE usage_account_hourly_rollups ADD COLUMN IF NOT EXISTS "
	var existing map[string]bool
	if db.isSQLite() {
		columns, err := db.sqliteTableColumns(ctx, "usage_account_hourly_rollups")
		if err != nil {
			return err
		}
		existing = make(map[string]bool)
		for name := range columns {
			existing[name] = true
		}
		alter = "ALTER TABLE usage_account_hourly_rollups ADD COLUMN "
	}
	for _, column := range []string{"cache_sample_requests", "cache_sample_hits", "cache_sample_input", "cache_sample_read", "cache_sample_unreported"} {
		if existing[column] {
			continue
		}
		if _, err := db.conn.ExecContext(ctx, alter+column+" BIGINT NOT NULL DEFAULT 0"); err != nil {
			return err
		}
	}
	return nil
}
