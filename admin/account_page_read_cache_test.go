package admin

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestAccountPageReadCacheRefreshAndCompleteness(t *testing.T) {
	var cache accountPageReadCache[int]
	n := 0
	load := func(context.Context) (int, bool, error) { n++; return n, true, nil }
	read := func(k string, fresh bool, want int) {
		t.Helper()
		got, err := cache.read(t.Context(), k, true, fresh, load)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	read("a", false, 1)
	read("a", false, 1)
	read("b", false, 2)
	read("a", true, 3)
	read("a", false, 3)
	entry := cache.entries["a"]
	entry.expires = time.Time{}
	cache.entries["a"] = entry
	read("a", false, 4)
	_, err := cache.read(t.Context(), "partial", true, false, func(context.Context) (int, bool, error) { return 99, false, nil })
	require.NoError(t, err)
	read("partial", false, 5)
	_, err = cache.read(t.Context(), "error", true, false, func(context.Context) (int, bool, error) { return 0, false, errors.New("failed") })
	require.Error(t, err)
	read("error", false, 6)
}

func TestAccountPageReadCacheWaiterCancellation(t *testing.T) {
	var cache accountPageReadCache[int]
	var calls atomic.Int32
	started, release, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{})
	load := func(ctx context.Context) (int, bool, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		defer close(stopped)
		select {
		case <-release:
			return 7, true, nil
		case <-ctx.Done():
			return 0, false, ctx.Err()
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := make(chan error, 1)
	go func() { _, err := cache.read(ctx, "k", true, false, load); a <- err }()
	<-started
	b := make(chan int, 1)
	go func() { v, _ := cache.read(t.Context(), "k", true, false, load); b <- v }()
	require.Eventually(t, func() bool {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		return cache.pending["k"] != nil && cache.pending["k"].waiters == 2
	}, time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, <-a, context.Canceled)
	select {
	case <-stopped:
		t.Fatal("another waiter still needs the SQL")
	default:
	}
	close(release)
	require.Equal(t, 7, <-b)
	require.EqualValues(t, 1, calls.Load())
	ctx2, cancel2 := context.WithCancel(t.Context())
	defer cancel2()
	single, done := make(chan struct{}), make(chan struct{})
	go func() {
		_, _ = cache.read(ctx2, "other", true, false, func(ctx context.Context) (int, bool, error) {
			close(single)
			<-ctx.Done()
			close(done)
			return 0, false, ctx.Err()
		})
	}()
	<-single
	cancel2()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("abandoned query was not canceled")
	}
}

func TestFullListBilledWindowsKeepsAccountsAndResetBoundariesSeparate(t *testing.T) {
	db := newTestAdminDB(t)
	ctx := t.Context()
	h := &Handler{db: db}
	first, err := db.InsertAccount(ctx, "full-list-first", "test", "")
	require.NoError(t, err)
	second, err := db.InsertAccount(ctx, "full-list-second", "test", "")
	require.NoError(t, err)
	start := time.Now().UTC().Add(-time.Hour)
	window := database.AccountBillingWindow{AccountID: first, Kind: database.AccountBillingWindowLong, Start: start, Duration: 7 * 24 * time.Hour}
	other := window
	other.AccountID = second
	firstKey := database.AccountBillingWindowKey{AccountID: first, Kind: window.Kind}
	secondKey := database.AccountBillingWindowKey{AccountID: second, Kind: window.Kind}

	initial, err := h.fullListBilledWindows(ctx, []database.AccountBillingWindow{window, other}, false)
	require.NoError(t, err)
	require.Len(t, initial, 2)
	require.Zero(t, initial[firstKey].Amount)
	require.Zero(t, initial[secondKey].Amount)

	event := &database.UsageLogInput{AccountID: first, Channel: "codex", Endpoint: "/v1/responses", Model: "gpt-5.4", StatusCode: 200, InputTokens: 10000, TotalTokens: 10000}
	require.NoError(t, db.InsertUsageLog(ctx, event))
	db.FlushUsageLogs()
	both := []database.AccountBillingWindow{window, other}
	direct, err := db.GetAccountsBilledWindowSnapshots(ctx, both)
	require.NoError(t, err)
	require.Positive(t, direct[firstKey].Amount)
	require.Zero(t, direct[secondKey].Amount)
	for _, fresh := range []bool{false, true} {
		got, err := h.fullListBilledWindows(ctx, both, fresh)
		require.NoError(t, err)
		require.Equal(t, direct, got)
	}
	onlyOther, err := h.fullListBilledWindows(ctx, []database.AccountBillingWindow{other}, false)
	require.NoError(t, err)
	require.Len(t, onlyOther, 1)
	require.Contains(t, onlyOther, secondKey)
	window.Start = window.Start.Add(window.Duration)
	next, err := h.fullListBilledWindows(ctx, []database.AccountBillingWindow{window}, false)
	require.NoError(t, err)
	require.True(t, next[firstKey].Start.Equal(window.Start))
	require.Zero(t, next[firstKey].Amount)
}

func TestFullListCacheEvictsOldVersionsAndPreservesOtherScopesOnRefresh(t *testing.T) {
	var c accountPageReadCache[int]
	n := 0
	read := func(key string, fresh bool) int {
		t.Helper()
		got, err := c.readWithLimit(t.Context(), key, true, fresh, 2, func(context.Context) (int, bool, error) {
			n++
			return n, true, nil
		})
		require.NoError(t, err)
		return got
	}
	require.Equal(t, 1, read("codex/v1", false))
	require.Equal(t, 2, read("all/v1", false))
	require.Equal(t, 3, read("all/v1", true))
	require.Equal(t, 1, read("codex/v1", false))
	require.Equal(t, 4, read("all/v2", false))
	require.Len(t, c.entries, 2)
	require.Contains(t, c.entries, "all/v2")
}

func TestAccountPageReadCacheCombinesInFlightAnchorObservation(t *testing.T) {
	var c accountPageReadCache[int]
	var calls atomic.Int32
	release := make(chan struct{})
	started := make(chan struct{})
	begin := func(ctx context.Context) (int, bool, error) {
		n := calls.Add(1)
		if n == 1 {
			close(started)
		}
		select {
		case <-release:
			return int(n), true, nil
		case <-ctx.Done():
			return 0, false, ctx.Err()
		}
	}
	scope := "page-1/epoch-1/account-2/credential-3/anchor-4"
	read := func(key string) int {
		value, err := c.readScoped(t.Context(), scope+key, scope, time.Minute, false, 4, time.Second*5, begin)
		if err != nil {
			t.Errorf("read: %v", err)
		}
		return value
	}
	results := make(chan int, 2)
	go func() { results <- read("/before") }()
	<-started
	go func() { results <- read("/after") }()
	require.Eventually(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.pending[scope] != nil && c.pending[scope].waiters == 2
	}, time.Second, time.Millisecond)
	other, err := c.readScoped(t.Context(), "new-epoch/after", "new-epoch", time.Minute, false, 4, time.Second*5, func(context.Context) (int, bool, error) { return 81, true, nil })
	require.NoError(t, err)
	require.Equal(t, 81, other)
	close(release)
	require.Equal(t, 1, <-results)
	require.Equal(t, 1, <-results)
	require.Equal(t, int32(1), calls.Load())
	// An actual stored revision change after completion must not hit the old entry.
	require.Equal(t, 2, read("/after"))
	require.Equal(t, 2, read("/after"))
	require.Equal(t, int32(2), calls.Load())
}

func TestAccountSortValuesClearAndRetainTieBreakers(t *testing.T) {
	a := &accountListSnapshotItem{ID: 1}
	b := &accountListSnapshotItem{ID: 2}
	a.setUsageSortValues(&database.AccountRequestCount{SuccessCount: 4, ErrorCount: 1, RetryErrorCount: 10}, &database.AccountTimeRangeUsage{Requests: 2, Tokens: 9, AccountBilled: 1})
	b.setUsageSortValues(&database.AccountRequestCount{SuccessCount: 6}, &database.AccountTimeRangeUsage{Requests: 2, Tokens: 9, AccountBilled: 0.5})
	rows := []*accountListSnapshotItem{a, b}
	sortAccountListItems(rows, "requests", "desc")
	require.Same(t, b, rows[0])
	sortAccountListItems(rows, "today", "desc")
	require.Same(t, a, rows[0])
	a.setUsageSortValues(nil, nil)
	require.Zero(t, a.TodayTokens)
	require.Zero(t, a.RequestCount)
	require.Zero(t, a.TodayAccountBilled)
	require.Zero(t, a.TodayRequests)
}
