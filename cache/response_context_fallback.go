package cache

import (
	"context"
	"encoding/json"
	"time"
)

// WithResponseContextReadFallback migrates context writes to a dedicated Redis
// while allowing existing response IDs to finish on the original backend. It
// never falls back after corrupt data or a transport error, and never double
// writes. Access tokens and locks continue to use the original TokenCache in
// main; this wrapper is installed only as the response-context backend.
func WithResponseContextReadFallback(target, source TokenCache) TokenCache {
	if source == nil || !source.SharedAcrossInstances() || source == target {
		return target
	}
	return &responseContextFallback{TokenCache: target, source: source}
}

type responseContextFallback struct {
	TokenCache
	source TokenCache
}

func (c *responseContextFallback) ConfigureSharedResponseCache(cfg SharedResponseCacheConfig) {
	for _, backend := range []TokenCache{c.TokenCache, c.source} {
		if controller, ok := backend.(SharedResponseCacheController); ok {
			controller.ConfigureSharedResponseCache(cfg)
		}
	}
}

func (c *responseContextFallback) SharedResponseCacheStats() SharedResponseCacheStats {
	if controller, ok := c.TokenCache.(SharedResponseCacheController); ok {
		return controller.SharedResponseCacheStats()
	}
	return SharedResponseCacheStats{}
}

func (c *responseContextFallback) SetPreparedResponseContext(ctx context.Context, key string, prepared PreparedResponseContext, ttl time.Duration) error {
	if writer, ok := c.TokenCache.(PreparedResponseContextWriter); ok {
		return writer.SetPreparedResponseContext(ctx, key, prepared, ttl)
	}
	return c.TokenCache.SetResponseContext(ctx, key, prepared.Items, ttl)
}

func (c *responseContextFallback) GetResponseContextWithLimits(ctx context.Context, key string, limits ResponseContextReadLimits) (ResponseContextReadResult, error) {
	for _, backend := range []TokenCache{c.TokenCache, c.source} {
		var result ResponseContextReadResult
		var err error
		if reader, ok := backend.(LogicalResponseContextReader); ok {
			result, err = reader.GetResponseContextWithLimits(ctx, key, limits)
		} else if reader, ok := backend.(BoundedResponseContextReader); ok {
			result, err = reader.GetResponseContextBounded(ctx, key, limits.WireBytes)
		} else {
			result.Items, err = backend.GetResponseContext(ctx, key)
			if len(result.Items) > 0 {
				result.Status = ResponseContextReadFound
			}
		}
		if err != nil || result.Status != ResponseContextReadMiss {
			if result.Status == ResponseContextReadFound {
				var size int64
				for _, item := range result.Items {
					size += int64(len(item))
				}
				if size > limits.LogicalBytes {
					return ResponseContextReadResult{Status: ResponseContextReadTooLarge}, nil
				}
			}
			return result, err
		}
	}
	return ResponseContextReadResult{Status: ResponseContextReadMiss}, nil
}

func (c *responseContextFallback) GetResponseContextBounded(ctx context.Context, key string, maxWireBytes int64) (ResponseContextReadResult, error) {
	return c.GetResponseContextWithLimits(ctx, key, ResponseContextReadLimits{LogicalBytes: maxWireBytes, WireBytes: maxWireBytes, Items: sharedContextMaxItems})
}

func (c *responseContextFallback) GetResponseContext(ctx context.Context, key string) ([]json.RawMessage, error) {
	result, err := c.GetResponseContextWithLimits(ctx, key, ResponseContextReadLimits{LogicalBytes: sharedContextMaxLogical, WireBytes: ResponseContextWireLimit(sharedContextMaxLogical, sharedContextMaxItems), Items: sharedContextMaxItems})
	if err != nil {
		return nil, err
	}
	return sharedResponseResultItems(result)
}
