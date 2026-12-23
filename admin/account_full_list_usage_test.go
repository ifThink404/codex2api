package admin

import (
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestFullListColdReadersUseOneLedgerQuery(t *testing.T) {
	h, ids, _ := newPagedAccountsHandler(t)
	ctx := t.Context()
	h.db.SetUsageLogConfig("all", 64, 120)
	require.NoError(t, h.db.InsertUsageLog(ctx, &database.UsageLogInput{AccountID: ids[0], RequestID: "ledger-comparison", StatusCode: 200, Model: "gpt-6-astra", Endpoint: "/v1/responses", InputTokens: 123456, OutputTokens: 27, TotalTokens: 123483, CachedTokens: 100000}))
	h.db.FlushUsageLogs()
	now := time.Now()
	five, seven, err := h.db.GetAccountUsageWindows(ctx, now.Add(-5*time.Hour), now.AddDate(0, 0, -7))
	require.NoError(t, err)
	require.NotNil(t, five[ids[0]])
	require.Positive(t, five[ids[0]].AccountBilled)
	replies := make(chan cachedUsageWindows, 20)
	ready := make(chan struct{})
	for range 20 {
		go func() { <-ready; a, b := h.getAccountUsageWindows(ctx); replies <- cachedUsageWindows{a, b} }()
	}
	close(ready)
	for range 20 {
		v := <-replies
		require.Equal(t, five, v.Usage5h)
		require.Equal(t, seven, v.Usage7d)
	}
	require.EqualValues(t, 1, h.fullListUsageQueries.Load())
	t.Logf("readers=20 heavy_queries=%d tokens=%d account=%g user=%g", h.fullListUsageQueries.Load(), five[ids[0]].Tokens, five[ids[0]].AccountBilled, five[ids[0]].UserBilled)
	// A second gateway sharing the same data cache must stop seeing the old
	// value immediately after a reset, even if it was not the one that reset it.
	peer := &Handler{db: h.db, cache: h.cache}
	a, b := peer.getAccountUsageWindows(ctx)
	require.Equal(t, five, a)
	require.Equal(t, seven, b)
	require.Zero(t, peer.fullListUsageQueries.Load())
	require.NoError(t, h.db.ClearUsageLogs(ctx))
	expectedFive, expectedSeven, err := h.db.GetAccountUsageWindows(ctx, now.Add(-5*time.Hour), now.AddDate(0, 0, -7))
	require.NoError(t, err)
	a, b = peer.getAccountUsageWindows(ctx)
	require.Equal(t, expectedFive, a)
	require.Equal(t, expectedSeven, b)
	require.EqualValues(t, 1, peer.fullListUsageQueries.Load())

}
