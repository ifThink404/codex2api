package proxy

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
)

// Cumulative, process-local counters. Use the existing transport classification
// and timings, independent of whether successful usage details are persisted.
type DeliveryMetrics struct {
	SWRoute429         uint64 `json:"sw_route_429"`
	SWQuota429         uint64 `json:"sw_quota_429"`
	ParentLock503      uint64 `json:"parent_lock_503"`
	SWFirstTextMillis  uint64 `json:"sw_first_text_ms"`
	SWFirstTextSamples uint64 `json:"sw_first_text_samples"`
}

type deliveryCounters struct {
	route429, quota429, parentLock503 atomic.Uint64
	firstTextMillis, firstTextSamples atomic.Uint64
}

var deliveryTotals deliveryCounters

func DeliveryMetricsSnapshot() DeliveryMetrics {
	return DeliveryMetrics{
		SWRoute429:         deliveryTotals.route429.Load(),
		SWQuota429:         deliveryTotals.quota429.Load(),
		ParentLock503:      deliveryTotals.parentLock503.Load(),
		SWFirstTextMillis:  deliveryTotals.firstTextMillis.Load(),
		SWFirstTextSamples: deliveryTotals.firstTextSamples.Load(),
	}
}

// Count at the SW failure boundary, while the original event or the WS
// terminal decision is still available. A later normalized 429 can mask a
// conflicting upstream status. Logging mode and repeated log reads are irrelevant.
func (c *deliveryCounters) rateLimit(ctx context.Context, code string, status int, data []byte, resp *http.Response) {
	if status != http.StatusTooManyRequests {
		return
	}
	var count *atomic.Uint64
	switch {
	case strings.EqualFold(code, "route_rate_limit_exceeded"):
		if !siwcQuotaStatusAllowed(nil, data) {
			return
		}
		count = &c.route429
	case strings.EqualFold(code, SIWCUsageLimitErrorCode):
		if !IsSIWCUsageLimit429(resp, data) {
			return
		}
		count = &c.quota429
	default:
		return
	}
	audit := upstreamTraceFromContext(ctx)
	if audit == nil {
		return
	}
	audit.mu.Lock()
	defer audit.mu.Unlock()
	a := audit.current
	if a == nil || a.countedLimit {
		return
	}
	for _, s := range []int{a.transport.HTTPStatus, a.transport.EventStatus, a.transport.HandshakeStatus} {
		if s >= 400 && s != http.StatusTooManyRequests {
			return
		}
	}
	count.Add(1)
	a.countedLimit = true
}
