package proxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCHeuristicIndependentRequestsDoNotQueue(t *testing.T) {
	e, a, mock, db := siwcMultiRuntime(t)
	// Explicit WS still uses overflow connections for independent requests;
	// Opted-in HTTP concurrency is covered by TestSIWCSupplementedSessionHTTPConcurrentTrafficProtectsFullPool.
	a.SIWCTransport = "ws"
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	body := []byte(siwcTestBody("", "a common opening prompt"))
	bind := func(ctx context.Context, body []byte) (*gin.Context, requestSessionIdentity) {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil).WithContext(ctx)
		c.Set(contextAPIKeyID, int64(101))
		attachUpstreamTrace(c, h.store)
		identity := resolveRequestSessionIdentity(c.Request.Header, body)
		h.bindResponseIdentity(c, identity, body)
		return c, identity
	}
	firstCtx, firstIdentity := bind(t.Context(), body)
	first, err := ExecuteSIWCRequest(firstCtx.Request.Context(), a, body, "proxy-a")
	require.NoError(t, err)
	defer first.Body.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	secondCtx, secondIdentity := bind(ctx, body)
	require.False(t, firstIdentity.stableIdentity)
	require.Equal(t, firstIdentity.affinityID, secondIdentity.affinityID, "account affinity may remain shared")
	second, err := ExecuteSIWCRequest(secondCtx.Request.Context(), a, body, "proxy-a")
	require.NoError(t, err, "matching prompt prefixes do not prove that two independent requests share a conversation")
	defer second.Body.Close()
	firstData, err := io.ReadAll(first.Body)
	require.NoError(t, err)
	_ = first.Body.Close()
	_, err = io.Copy(io.Discard, second.Body)
	require.NoError(t, err)
	_ = second.Body.Close()
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.NotEqual(t, seen[0].Connection, seen[1].Connection)
	require.NotEqual(t, seen[0].Header.Get("Thread-Id"), seen[1].Header.Get("Thread-Id"))
	require.Equal(t, seen[0].Header.Get("Authorization"), seen[1].Header.Get("Authorization"))
	require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
	require.JSONEq(t, gjson.GetBytes(body, "input").Raw, gjson.GetBytes(seen[1].Body, "input").Raw)
	queue := snapshotUpstreamTrace(secondCtx.Request.Context()).Transport.SIWC.ConnectionQueue
	require.Equal(t, "heuristic_overflow", queue.ScopeKind)
	require.Equal(t, "acquired", queue.Result)
	require.Zero(t, queue.WaitingRequests)
	var previous string
	require.NoError(t, ReadSSEStreamWithEvent(bytes.NewReader(firstData), func(_ string, data []byte) bool {
		if gjson.GetBytes(data, "type").String() == "response.completed" {
			previous = gjson.GetBytes(data, "response.id").String()
		}
		return true
	}))
	require.NotEmpty(t, previous)
	nextBody := []byte(siwcTestBody(previous, "continue by explicit response"))
	nextCtx, _ := bind(t.Context(), nextBody)
	next, err := ExecuteSIWCRequest(nextCtx.Request.Context(), a, nextBody, "proxy-a")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, next.Body)
	require.NoError(t, err)
	_ = next.Body.Close()
	seen = mock.snapshot()
	require.Len(t, seen, 3)
	require.Equal(t, seen[0].Connection, seen[2].Connection, "an explicit previous response still reuses its own socket")
	require.Equal(t, seen[0].Header.Get("Thread-Id"), seen[2].Header.Get("Thread-Id"))
}
