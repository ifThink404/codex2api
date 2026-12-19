package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func seedPlusPoolAccounts(tb testing.TB, db *database.DB, store *auth.Store, count int) []int64 {
	tb.Helper()
	ctx := context.Background()
	ids := make([]int64, 0, count)
	concurrency := int64(2)
	for i := 0; i < count; i++ {
		index := i + 1
		email := fmt.Sprintf("plus-sw-%04d@example.test", index)
		regID := fmt.Sprintf("siwc-reg-%04d", index)
		creds, err := auth.SIWCCredentialFields(&auth.SIWCCredentials{
			Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: fmt.Sprintf("oaiapp_pool_%d", index),
			Subject: fmt.Sprintf("subject-plus-%d", index), Email: email,
			AccessToken: fmt.Sprintf("sw-at-secret-%d", index), RefreshToken: fmt.Sprintf("sw-rt-secret-%d", index),
			IDToken:   fmt.Sprintf("id-oaiapp_pool_%d", index),
			TokenType: "Bearer", RedirectURI: auth.SIWCOpenClawRedirectURI,
			AuthorizationProfile: auth.SIWCProfileOpenClaw, Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct", "offline_access"},
			SavedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour).UTC(),
		})
		if err != nil {
			tb.Fatalf("build siwc credentials %d: %v", i, err)
		}
		_, id, _, err := db.SaveNewSIWCAuthorization(ctx, &database.SIWCRecord{
			ID: regID, ClientID: fmt.Sprintf("oaiapp_pool_%d", index), Subject: fmt.Sprintf("subject-plus-%d", index),
			Credentials: creds,
		}, 0, true)
		if err != nil {
			tb.Fatalf("insert siwc account %d: %v", i, err)
		}
		updates := map[string]interface{}{
			"plan_type":   "plus",
			"siwc_models": []string{"gpt-5.3-codex-spark"},
		}
		if i%11 != 0 {
			updates[auth.WebQuotaCredentialKey] = webQuotaImportFixture(email, fmt.Sprintf("web-at-secret-%d", index), fmt.Sprintf("ws-plus-%d", index), "plus", time.Now().Add(7*24*time.Hour))
		}
		if err := db.UpdateCredentials(ctx, id, updates); err != nil {
			tb.Fatalf("update credentials %d: %v", id, err)
		}
		if err := db.UpdateAccountSchedulerConfig(ctx, id, database.OptionalNullInt64{}, database.OptionalNullInt64{
			Set: true, Value: sql.NullInt64{Int64: concurrency, Valid: true},
		}, database.OptionalInt64Slice{}); err != nil {
			tb.Fatalf("set base concurrency %d: %v", id, err)
		}
		ids = append(ids, id)
	}
	if store != nil {
		if err := store.Init(ctx); err != nil {
			tb.Fatalf("store.Init: %v", err)
		}
		now := time.Now()
		for i, id := range ids {
			acc := store.FindByID(id)
			if acc == nil {
				continue
			}
			switch {
			case i%10 == 3:
				reset5h := now.Add(time.Duration(30+i%90) * time.Minute)
				acc.SetUsageSnapshot5hAt(100, reset5h, now)
				acc.SetUsageSnapshot(float64(15+i%13), now)
				acc.SetReset7dAt(now.Add(96 * time.Hour))
				store.MarkCooldown(acc, time.Until(reset5h), "rate_limited_5h")
			case i%17 == 5:
				acc.SetUsageSnapshot5hAt(42, now.Add(2*time.Hour), now)
				acc.SetUsageSnapshot(100, now)
				acc.SetReset7dAt(now.Add(72 * time.Hour))
				store.MarkCooldown(acc, 72*time.Hour, "rate_limited_7d")
			case i%19 == 7:
				store.MarkCooldownWithError(acc, 24*time.Hour, "unauthorized", "token_revoked")
			default:
				acc.SetUsageSnapshot5hAt(float64(10+i%60), now.Add(3*time.Hour), now)
				acc.SetUsageSnapshot(float64(15+i%12), now)
				acc.SetReset7dAt(now.Add(120 * time.Hour))
			}
		}
	}
	return ids
}

func newBatchGroupsTestHandler(t *testing.T) (*Handler, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 4, LazyMode: true})
	store.SetLazyMode(true)
	store.SetUsageProbeFunc(func(context.Context, *auth.Account) error { return nil })
	t.Cleanup(store.Stop)
	tokenCache := cache.NewMemory(1)
	t.Cleanup(func() { _ = tokenCache.Close() })
	h := NewHandler(store, db, tokenCache, nil, "")
	h.probeUsage = nil
	r := gin.New()
	r.GET("/api/admin/accounts", h.ListAccounts)
	r.GET("/api/admin/accounts/batch-groups", h.ListAccountBatchGroups)
	r.POST("/api/admin/accounts/batch-usage-refresh", h.BatchRefreshAccountUsage)
	r.POST("/api/admin/accounts/:id/usage/refresh", h.RefreshAccountUsage)
	return h, r
}

func getBatchGroups(t *testing.T, r *gin.Engine, target string) (*httptest.ResponseRecorder, accountBatchGroupsResponse) {
	t.Helper()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
	var resp accountBatchGroupsResponse
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal error: %v\nbody prefix: %.600s", err, w.Body.String())
		}
	}
	return w, resp
}

func TestAccountBatchGroupsChunkingPaginationAndAggregates(t *testing.T) {
	h, r := newBatchGroupsTestHandler(t)
	ctx := context.Background()
	ids := seedPlusPoolAccounts(t, h.db, h.store, 123)
	// Disable one account so the disabled bucket is exercised.
	require.NoError(t, h.db.SetAccountEnabled(ctx, ids[0], false))
	require.NoError(t, h.store.LoadAccountByID(ctx, ids[0]))
	h.invalidateAccountSnapshotCaches()

	w, first := getBatchGroups(t, r, "/api/admin/accounts/batch-groups?channel=codex&status=all")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, 123, first.Total)
	require.Equal(t, 3, first.TotalGroups)
	require.Equal(t, 50, first.ChunkSize)
	require.Equal(t, 1, first.Page)
	require.Len(t, first.Groups, 3)
	require.Equal(t, 123, first.PlusTotal)
	require.Greater(t, first.PureSIWCTotal, 100)
	require.Greater(t, first.MissingWebQuotaTotal, 0)

	body := w.Body.String()
	require.NotContains(t, body, "web-at-secret-")
	require.NotContains(t, body, `"access_token"`)
	require.NotContains(t, body, `"refresh_token"`)

	g1 := first.Groups[0]
	require.Equal(t, 1, g1.GroupIndex)
	require.Equal(t, 50, g1.Count)
	require.Equal(t, ids[0], g1.StartID)
	require.Equal(t, ids[49], g1.EndID)
	require.Len(t, g1.IDs, 50)
	require.Len(t, g1.Accounts, 50)
	require.Equal(t, "plus", g1.PlanType)
	require.Equal(t, 1, g1.DisabledCount)
	require.Greater(t, g1.AvailableCount, 0)
	require.Greater(t, g1.Cooling5hCount, 0)
	require.Greater(t, g1.AbnormalCount, 0)
	require.Equal(t, 50, g1.AvailableCount+g1.CoolingCount+g1.AbnormalCount+g1.DisabledCount+g1.UnsampledCount)
	require.NotNil(t, g1.AvgUsagePercent5h)
	require.NotNil(t, g1.AvgUsagePercent7d)
	require.NotEmpty(t, g1.EarliestReset5hAt)
	require.NotEmpty(t, g1.CoolingReset5hAt)
	require.Greater(t, g1.AvailableConcurrency, int64(0))
	for _, acc := range g1.Accounts {
		require.False(t, acc.DetailLoaded)
		require.Equal(t, "plus", acc.PlanType)
		require.True(t, acc.SIWC)
		require.Equal(t, "pending", acc.RequestCountsState)
	}

	g3 := first.Groups[2]
	require.Equal(t, 23, g3.Count)
	require.Equal(t, ids[100], g3.StartID)
	require.Equal(t, ids[122], g3.EndID)
	require.Len(t, g3.Accounts, 23)

	// Page size in groups (page_size=2 -> 2 groups per page).
	_, paged := getBatchGroups(t, r, "/api/admin/accounts/batch-groups?channel=codex&status=all&page=2&page_size=2")
	require.Equal(t, 2, paged.Page)
	require.Len(t, paged.Groups, 1)
	require.Equal(t, 3, paged.Groups[0].GroupIndex)
	require.Equal(t, 23, paged.Groups[0].Count)

	// Out-of-range page clamps to last page.
	_, clamped := getBatchGroups(t, r, "/api/admin/accounts/batch-groups?channel=codex&status=all&page=99&page_size=2")
	require.Equal(t, 2, clamped.Page)
	require.Len(t, clamped.Groups, 1)

	// Empty result.
	wEmpty, empty := getBatchGroups(t, r, "/api/admin/accounts/batch-groups?channel=codex&search=no-such-account")
	require.Equal(t, http.StatusOK, wEmpty.Code)
	require.Zero(t, empty.Total)
	require.Zero(t, empty.TotalGroups)
	require.Empty(t, empty.Groups)
	require.Equal(t, 1, empty.Page)
}

func TestAccountBatchGroupsFiltersAndBoundaries(t *testing.T) {
	h, r := newBatchGroupsTestHandler(t)
	ids := seedPlusPoolAccounts(t, h.db, h.store, 60)
	teamID, err := h.db.InsertAccountWithCredentials(context.Background(), "team-oauth", map[string]interface{}{
		"email": "team-oauth@example.test", "plan_type": "team", "refresh_token": "team-rt-secret",
	}, "")
	require.NoError(t, err)
	require.NoError(t, h.store.LoadAccountByID(context.Background(), teamID))
	h.invalidateAccountSnapshotCaches()

	// plan=plus excludes the team account.
	_, plusOnly := getBatchGroups(t, r, "/api/admin/accounts/batch-groups?channel=codex&plan=plus&status=all")
	require.Equal(t, 60, plusOnly.Total)
	require.Equal(t, 2, plusOnly.TotalGroups)
	require.Len(t, plusOnly.Groups, 2)
	require.Equal(t, 10, plusOnly.Groups[1].Count)

	// status=rate_limited_5h matches only 5h-cooling accounts.
	_, cooling5h := getBatchGroups(t, r, "/api/admin/accounts/batch-groups?channel=codex&status=rate_limited_5h")
	require.Equal(t, 6, cooling5h.Total)
	require.Len(t, cooling5h.Groups, 1)
	require.Equal(t, 6, cooling5h.Groups[0].Cooling5hCount)

	// web_quota=missing matches only pure SW accounts without web_quota.
	_, missingWQ := getBatchGroups(t, r, "/api/admin/accounts/batch-groups?channel=codex&web_quota=missing&status=all")
	require.Equal(t, 6, missingWQ.Total)
	for _, acc := range missingWQ.Groups[0].Accounts {
		require.True(t, acc.SIWC)
		require.False(t, acc.WebQuotaAvailable)
	}

	// pure_siwc=true + search by email.
	_, searched := getBatchGroups(t, r, "/api/admin/accounts/batch-groups?channel=codex&pure_siwc=true&search=plus-sw-0059&status=all")
	require.Equal(t, 1, searched.Total)
	require.Equal(t, ids[58], searched.Groups[0].StartID)
	require.Equal(t, ids[58], searched.Groups[0].EndID)

	// Fewer than 50 accounts produces a single partial chunk.
	_, small := getBatchGroups(t, r, "/api/admin/accounts/batch-groups?channel=codex&plan=team&status=all")
	require.Equal(t, 1, small.Total)
	require.Equal(t, 1, small.TotalGroups)
	require.Equal(t, 1, small.Groups[0].Count)
	require.Equal(t, "team", small.Groups[0].PlanType)

	for _, invalid := range []string{
		"/api/admin/accounts/batch-groups?chunk_size=0",
		"/api/admin/accounts/batch-groups?chunk_size=101",
		"/api/admin/accounts/batch-groups?page_size=21",
		"/api/admin/accounts/batch-groups?chunk_size=100&page_size=6",
		"/api/admin/accounts/batch-groups?pure_siwc=maybe",
		"/api/admin/accounts/batch-groups?web_quota=unknown",
		"/api/admin/accounts/batch-groups?page=0",
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, invalid, nil))
		require.Equal(t, http.StatusBadRequest, w.Code, invalid)
	}
}

func TestBatchRefreshAccountUsageConcurrencyIsolationAndDedup(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := inFlight.Add(1)
		defer inFlight.Add(-1)
		calls.Add(1)
		for {
			prev := maxInFlight.Load()
			if current <= prev || maxInFlight.CompareAndSwap(prev, current) {
				break
			}
		}
		authHeader := r.Header.Get("Authorization")
		if strings.Contains(authHeader, "web-at-secret-3") {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"detail":"expired"}`)
			return
		}
		time.Sleep(40 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"plan_type":"plus","rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":23.5,"limit_window_seconds":18000,"reset_at":1999999000},"secondary_window":{"used_percent":19,"limit_window_seconds":604800,"reset_at":1999999900}},"credits":{"has_credits":false,"unlimited":false,"balance":"0"}}`)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL))

	h, r := newBatchGroupsTestHandler(t)
	ids := seedPlusPoolAccounts(t, h.db, h.store, 12)

	// Validation boundaries.
	tooManyIDs := make([]string, 51)
	for i := range tooManyIDs {
		tooManyIDs[i] = strconv.Itoa(i + 1)
	}
	for _, payload := range []string{
		`{}`,
		`{"ids":[]}`,
		`{"ids":[-1]}`,
		fmt.Sprintf(`{"ids":[%s]}`, strings.Join(tooManyIDs, ",")),
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/admin/accounts/batch-usage-refresh", strings.NewReader(payload)))
		require.Equal(t, http.StatusBadRequest, w.Code, payload)
	}

	// Duplicate IDs collapse; one upstream 401 and one missing web_quota do not fail peers; missing ID is isolated.
	requestIDs := append([]int64{ids[1], ids[1]}, ids[2:9]...)
	requestIDs = append(requestIDs, ids[0], 999999)
	body, _ := json.Marshal(map[string]interface{}{"ids": requestIDs})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/admin/accounts/batch-usage-refresh", strings.NewReader(string(body))))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp batchUsageRefreshResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, 10, resp.Total)
	require.Equal(t, 7, resp.Succeeded)
	require.Equal(t, 3, resp.Failed)
	require.LessOrEqual(t, maxInFlight.Load(), int32(accountBatchUsageRefreshWorkers))
	require.GreaterOrEqual(t, maxInFlight.Load(), int32(2))

	byID := make(map[int64]batchUsageRefreshItem, len(resp.Results))
	for _, item := range resp.Results {
		byID[item.ID] = item
	}
	require.True(t, byID[ids[1]].Success)
	require.NotNil(t, byID[ids[1]].UsagePercent5h)
	require.InDelta(t, 23.5, *byID[ids[1]].UsagePercent5h, 0.001)
	require.True(t, byID[ids[1]].WebQuotaAvailable)
	require.Equal(t, "plus", byID[ids[1]].PlanType)
	require.False(t, byID[ids[0]].Success, "ids[0] has no web_quota credential")
	require.False(t, byID[ids[2]].Success, "ids[2] (web-at-secret-3) returns 401")
	require.False(t, byID[999999].Success)
	require.NotContains(t, w.Body.String(), "web-at-secret-")

	// Concurrent background probe holds the per-account gate: manual + batch
	// refreshes coalesce onto the in-flight observation instead of re-hitting upstream.
	target := h.store.FindByID(ids[9])
	require.NotNil(t, target)
	require.True(t, target.TryBeginUsageProbe())
	target.SetUsageSnapshot5hAt(5, time.Now().Add(time.Hour), time.Now().Add(-time.Minute))
	beforeCalls := calls.Load()
	release := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	var singleCode, batchCode atomic.Int32
	go func() {
		defer wg.Done()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/admin/accounts/%d/usage/refresh", ids[9]), nil))
		singleCode.Store(int32(rec.Code))
	}()
	go func() {
		defer wg.Done()
		payload := fmt.Sprintf(`{"ids":[%d]}`, ids[9])
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/admin/accounts/batch-usage-refresh", strings.NewReader(payload)))
		batchCode.Store(int32(rec.Code))
	}()
	time.Sleep(80 * time.Millisecond)
	target.SetUsageSnapshot5hAt(66, time.Now().Add(2*time.Hour), time.Now())
	target.FinishUsageProbe()
	close(release)
	wg.Wait()
	<-release
	require.Equal(t, int32(http.StatusOK), singleCode.Load())
	require.Equal(t, int32(http.StatusOK), batchCode.Load())
	require.Zero(t, calls.Load()-beforeCalls, "in-flight probe must deduplicate manual and batch refreshes")
}

func TestPlusPoolThousandAccountsBatchGroupsLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 1,200-account latency test in -short mode")
	}
	h, r := newBatchGroupsTestHandler(t)
	seedPlusPoolAccounts(t, h.db, h.store, 1200)

	startCold := time.Now()
	wCold, cold := getBatchGroups(t, r, "/api/admin/accounts/batch-groups?channel=codex&plan=plus&status=all&page=1&page_size=4")
	coldElapsed := time.Since(startCold)
	require.Equal(t, http.StatusOK, wCold.Code)
	require.Equal(t, 1200, cold.Total)
	require.Equal(t, 24, cold.TotalGroups)
	require.Len(t, cold.Groups, 4)

	var warmElapsed time.Duration
	for i := 0; i < 10; i++ {
		start := time.Now()
		w, page := getBatchGroups(t, r, "/api/admin/accounts/batch-groups?channel=codex&plan=plus&status=all&page=2&page_size=4")
		warmElapsed += time.Since(start)
		require.Equal(t, http.StatusOK, w.Code)
		require.Len(t, page.Groups, 4)
	}
	avgWarm := warmElapsed / 10

	startPage := time.Now()
	wPage := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&plan=plus&status=all&page=1&page_size=50&counts=deferred")
	pageElapsed := time.Since(startPage)
	require.Equal(t, http.StatusOK, wPage.Code)

	t.Logf("1,200 Plus pure-SW accounts: cold batch-groups=%v, warm batch-groups avg=%v, warm view=page(50)=%v", coldElapsed, avgWarm, pageElapsed)
	require.Less(t, avgWarm, 50*time.Millisecond, "warm batch-groups must stay in the millisecond range")
}

func BenchmarkPlusPoolBatchGroupsVsPage(b *testing.B) {
	gin.SetMode(gin.TestMode)
	driver := "sqlite"
	dsn := filepath.Join(b.TempDir(), "plus-pool-bench.sqlite")
	if pgDSN := os.Getenv("CODEX2API_TEST_POSTGRES_DSN"); pgDSN != "" {
		driver = "postgres"
		dsn = pgDSN
	}
	db, err := database.New(driver, dsn)
	if err != nil {
		b.Fatalf("open %s: %v", driver, err)
	}
	b.Cleanup(func() { _ = db.Close() })
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 4, LazyMode: true})
	store.SetUsageProbeFunc(func(context.Context, *auth.Account) error { return nil })
	b.Cleanup(store.Stop)
	tokenCache := cache.NewMemory(1)
	b.Cleanup(func() { _ = tokenCache.Close() })
	h := NewHandler(store, db, tokenCache, nil, "")
	h.probeUsage = nil
	r := gin.New()
	r.GET("/api/admin/accounts", h.ListAccounts)
	r.GET("/api/admin/accounts/batch-groups", h.ListAccountBatchGroups)

	const poolSize = 2000
	ctx := context.Background()
	if driver == "postgres" {
		existing, err := db.ListActive(ctx)
		if err != nil || len(existing) != 0 {
			b.Skip("CODEX2API_TEST_POSTGRES_DSN benchmark requires an empty disposable database")
		}
	}
	seedPlusPoolAccounts(b, db, store, poolSize)

	// Prime request-count cache so steady-state comparisons focus on list/group cost.
	warm := httptest.NewRecorder()
	r.ServeHTTP(warm, httptest.NewRequest(http.MethodGet, "/api/admin/accounts/batch-groups?channel=codex&plan=plus&status=all&page=1&page_size=4", nil))
	if warm.Code != http.StatusOK {
		b.Fatalf("warmup status=%d body=%s", warm.Code, warm.Body.String())
	}

	b.Run("cold_batch_groups_2000", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			h.invalidateAccountSnapshotCaches()
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/admin/accounts/batch-groups?channel=codex&plan=plus&status=all&page=1&page_size=4", nil))
			if w.Code != http.StatusOK {
				b.Fatalf("status=%d", w.Code)
			}
		}
	})

	b.Run("warm_batch_groups_200_accounts", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			page := strconv.Itoa((i % 10) + 1)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/admin/accounts/batch-groups?channel=codex&plan=plus&status=all&page_size=4&fresh=1&page="+page, nil))
			if w.Code != http.StatusOK {
				b.Fatalf("status=%d", w.Code)
			}
		}
	})

	b.Run("warm_view_page_50", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			w := invokeListAccountsBench(b, h, "/api/admin/accounts?view=page&channel=codex&plan=plus&status=all&page=1&page_size=50&counts=deferred")
			if w.Code != http.StatusOK {
				b.Fatalf("status=%d", w.Code)
			}
		}
	})

	b.Run("warm_view_page_500", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			w := invokeListAccountsBench(b, h, "/api/admin/accounts?view=page&channel=codex&plan=plus&status=all&page=1&page_size=500&counts=deferred")
			if w.Code != http.StatusOK {
				b.Fatalf("status=%d", w.Code)
			}
		}
	})
}

func invokeListAccountsBench(b *testing.B, handler *Handler, target string) *httptest.ResponseRecorder {
	b.Helper()
	recorder := httptest.NewRecorder()
	ginContext, _ := gin.CreateTestContext(recorder)
	ginContext.Request = httptest.NewRequest(http.MethodGet, target, nil)
	handler.ListAccounts(ginContext)
	return recorder
}
