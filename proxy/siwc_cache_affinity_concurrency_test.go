package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func siwcCacheOnlyContext(h *Handler, ctx context.Context, body []byte, header string) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil).WithContext(siwcQueueTraceContext(withSIWCTiming(ctx), NewUpstreamSessionUUID()))
	c.Request.Header.Set("User-Agent", "Go-http-client/2.0")
	c.Set(contextAPIKeyID, int64(101))
	if header != "" {
		c.Request.Header.Set(header, "shared-conversation")
	}
	h.resolveRequestSessionIdentityForContext(c, body)
	return c
}

// Match the incident's metadata-poor shape: two input items, JSON mode, shared
// prompt_cache_key, no thread/session metadata, and differing large payloads.
func TestSIWCCacheOnlyConcurrentRequestsDoNotSerialize(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, mock, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	a.SIWCTransport = "ws"
	e.store.SetMaxConcurrency(64)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	body := func(size int) []byte {
		b, _ := json.Marshal(map[string]any{"model": "gpt-6-astra", "stream": true,
			"prompt_cache_key": "shared-cache-template", "text": map[string]any{"format": map[string]string{"type": "json_object"}},
			"input": []map[string]string{{"role": "developer", "content": "return JSON"}, {"role": "user", "content": strings.Repeat("x", size)}}})
		return b
	}
	firstBody, secondBody := body(476000), body(2045000)
	firstContext := siwcCacheOnlyContext(h, ctx, firstBody, "")
	require.Equal(t, "cache_affinity", firstContext.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding).transportScopeKind)
	first, err := ExecuteSIWCRequest(firstContext.Request.Context(), a, firstBody, "proxy-a")
	require.NoError(t, err)
	defer first.Body.Close() // Intentionally leave one upstream stream active.
	const requests = 38
	type result struct {
		err   error
		queue *siwcConnectionQueueDiagnostic
	}
	results := make(chan result, requests)
	var wg sync.WaitGroup
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := siwcCacheOnlyContext(h, ctx, secondBody, "")
			response, err := ExecuteSIWCRequest(c.Request.Context(), a, secondBody, "proxy-a")
			if response != nil {
				_, readErr := io.Copy(io.Discard, response.Body)
				closeErr := response.Body.Close()
				if err == nil {
					err = readErr
				}
				if err == nil {
					err = closeErr
				}
			}
			var queue *siwcConnectionQueueDiagnostic
			if d := snapshotUpstreamTrace(c.Request.Context()).Transport; d != nil && d.SIWC != nil {
				queue = d.SIWC.ConnectionQueue
			}
			results <- result{err, queue}
		}()
	}
	wg.Wait()
	close(results)
	failed, busy := 0, 0
	for result := range results {
		if result.err != nil {
			failed++
			if isSIWCSessionBusy(result.err) {
				busy++
			}
		}
		if result.queue != nil && result.queue.Result == "timeout" {
			t.Logf("timeout source=%s scope=%s identity=%+v waiters=%d", result.queue.LookupSource, result.queue.ScopeKind, result.queue.Request, result.queue.WaitingRequests)
		}
	}
	t.Logf("requests=%d failed=%d session_connection_busy=%d upstream_requests=%d", requests, failed, busy, len(mock.snapshot()))
	require.Zero(t, failed, "independent requests sharing only a cache key must run while the first stream is held")
	_, err = io.Copy(io.Discard, first.Body)
	require.NoError(t, err)
	require.NoError(t, first.Body.Close())
	seen := mock.snapshot()
	require.Len(t, seen, requests+1)
	for _, call := range seen {
		require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(call.Body, "prompt_cache_key").String())
		require.False(t, gjson.GetBytes(call.Body, "previous_response_id").Exists(), "independent inputs must not inherit another request's response")
	}
}

func TestSIWCExplicitConversationCanOverflowWithoutIdempotency(t *testing.T) {
	smallSIWCTransportSettings(t)
	for _, header := range []string{"Session-Id", "Conversation-Id", "X-Session-ID", "OpenAI-Session-ID", "X-Session-Affinity"} {
		t.Run(header, func(t *testing.T) {
			e, a, _, db := siwcMultiRuntime(t)
			h := NewHandler(e.store, db, nil, nil)
			h.siwcOnce.Do(func() { h.siwcRuntime = e })
			body := []byte(`{"model":"gpt-6-astra","prompt_cache_key":"shared-cache-template","input":"hello"}`)
			c := siwcCacheOnlyContext(h, t.Context(), body, header)
			binding := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
			_, release, err := e.acquireAdmission(c.Request.Context(), a, binding.owner, binding.session, body)
			require.NoError(t, err)
			defer release()
			next := siwcCacheOnlyContext(h, t.Context(), body, header)
			_, undo, err := e.acquireAdmission(next.Request.Context(), a, binding.owner, binding.session, body)
			defer undo()
			require.NoError(t, err)
			q := siwcConnectionQueueSnapshot(next.Request.Context())
			require.NotNil(t, q.BranchDecision)
			require.Equal(t, "capacity_priority", q.BranchDecision.Reason)
		})
	}
}
