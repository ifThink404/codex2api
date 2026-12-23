package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
)

// Only the deployment probe re-reads settings. Keep /health independent of
// both data stores and never return connection parameters or settings values.
type settingsReadiness struct {
	db       *database.DB
	accounts *auth.Store
	cache    cache.TokenCache
}

// Compare effective values, including administrative overrides that have
// changed since this process started. This check never applies settings.
func (r settingsReadiness) mismatch(s *database.SystemSettings) string {
	if s == nil {
		return "missing_settings"
	}
	live := proxy.CurrentRuntimeSettings()
	expected := proxy.NormalizeRuntimeSettings(proxy.RuntimeSettings{
		StreamFlushPolicy: s.StreamFlushPolicy, StreamFlushIntervalMS: s.StreamFlushIntervalMS,
		FirstTokenMode:       s.FirstTokenMode,
		SIWCWSMaxConnections: s.SIWCWSMaxConnections, SIWCWSHandshakeMaxConnections: s.SIWCWSHandshakeMaxConnections,
		SIWCHTTPMaxConnections: s.SIWCHTTPMaxConnections, SIWCTransportQueueTimeoutSeconds: s.SIWCTransportQueueTimeoutSeconds,
		SIWCDispatchWaitMaxMS: s.SIWCDispatchWaitMaxMS,
		SIWCWSMaxPayloadMiB: s.SIWCWSMaxPayloadMiB, SIWCForwardMode: s.SIWCForwardMode,
	})
	switch {
	case live.PlusSharedCacheSessionEnabled != s.PlusSharedCacheSessionEnabled:
		return "plus_cache_session"
	case r.accounts.GetMaxConcurrency() != s.MaxConcurrency:
		return "max_concurrency"
	case r.accounts.GetMaxRetries() != max(0, s.MaxRetries) || r.accounts.GetMaxRateLimitRetries() != max(0, s.MaxRateLimitRetries):
		return "retries"
	case r.db.Driver() == "postgres" && s.PgMaxConns > 0 && r.db.Stats().MaxOpenConnections != s.PgMaxConns:
		return "pg_max_conns"
	case s.RedisPoolSize > 0 && r.cache.PoolSize() != s.RedisPoolSize:
		return "redis_pool_size"
	case r.db.GetUsageLogMode() != database.NormalizeUsageLogMode(s.UsageLogMode) || r.db.GetUsageMeteringEnabled() != s.UsageMeteringEnabled:
		return "usage_logging"
	case live.StreamFlushPolicy != expected.StreamFlushPolicy || live.StreamFlushIntervalMS != expected.StreamFlushIntervalMS || live.FirstTokenMode != expected.FirstTokenMode || live.CodexEarlySSEPassthrough != s.CodexEarlySSEPassthroughEnabled:
		return "stream_delivery"
	case live.SIWCWSMaxConnections != expected.SIWCWSMaxConnections || live.SIWCWSHandshakeMaxConnections != expected.SIWCWSHandshakeMaxConnections || live.SIWCHTTPMaxConnections != expected.SIWCHTTPMaxConnections:
		return "siwc_connections"
	case live.SIWCTransportQueueTimeoutSeconds != expected.SIWCTransportQueueTimeoutSeconds || live.SIWCWSMaxPayloadMiB != expected.SIWCWSMaxPayloadMiB || live.SIWCForwardMode != expected.SIWCForwardMode || live.SIWCDispatchWaitMaxMS != expected.SIWCDispatchWaitMaxMS:
		return "siwc_transport"
	}
	return ""
}

func (r settingsReadiness) check(ctx context.Context) string {
	settings, err := r.db.GetSystemSettings(ctx)
	if err != nil {
		return "settings_unavailable"
	}
	if field := r.mismatch(settings); field != "" {
		return field
	}
	if err := r.cache.Ping(ctx); err != nil {
		return "cache_unavailable"
	}
	return ""
}

func (r settingsReadiness) serve(c *gin.Context) {
	// Use the TCP peer, never forwarded headers. The deployer probes from
	// inside the candidate container, before routing any public traffic.
	host, _, err := net.SplitHostPort(c.Request.RemoteAddr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	c.Header("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	if reason := r.check(ctx); reason != "" {
		log.Printf("发布就绪检查失败 (%s)", reason)
		c.String(http.StatusServiceUnavailable, "unavailable")
		return
	}
	c.String(http.StatusOK, "ready")
}
