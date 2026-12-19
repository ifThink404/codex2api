package admin

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestAutoReset7dRequiresExactAuthoritativeWeeklyWindow(t *testing.T) {
	now := time.Now()
	reset := now.Add(time.Hour).Unix()
	for _, tc := range []struct {
		name    string
		seconds int64
		pct     float64
		want    bool
	}{
		{"5h", 18000, 100, false}, {"monthly", 2592000, 100, false}, {"unknown", 0, 100, false},
		{"below", 604800, 99.99, false}, {"weekly", 604800, 100, true}, {"over", 604800, 101, true},
		{"nan", 604800, math.NaN(), false}, {"infinite", 604800, math.Inf(1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := &proxy.WhamUsage{}
			u.RateLimit.LimitReached = true
			u.RateLimit.SecondaryWindow = &proxy.WhamUsageWindow{UsedPercent: tc.pct, LimitWindowSeconds: tc.seconds, ResetAt: reset}
			_, ok := exhaustedResetCredit7dWindow(u, now)
			require.Equal(t, tc.want, ok)
		})
	}
	u := &proxy.WhamUsage{}
	u.RateLimit.PrimaryWindow = &proxy.WhamUsageWindow{UsedPercent: 100, LimitWindowSeconds: 604800, ResetAt: reset}
	_, ok := exhaustedResetCredit7dWindow(u, now)
	require.True(t, ok, "primary can be the weekly window")
	u.RateLimit.PrimaryWindow.ResetAt = now.Add(-time.Minute).Unix()
	_, ok = exhaustedResetCredit7dWindow(u, now)
	require.False(t, ok)
	u.RateLimit.PrimaryWindow.ResetAt = 0
	u.RateLimit.PrimaryWindow.ResetAfterSeconds = 3600
	_, ok = exhaustedResetCredit7dWindow(u, now)
	require.False(t, ok, "relative countdown cannot provide a stable redemption identity")
	u.RateLimit.PrimaryWindow.ResetAt = now.Add(8 * 24 * time.Hour).Unix()
	_, ok = exhaustedResetCredit7dWindow(u, now)
	require.False(t, ok, "malformed weekly reset boundary cannot authorize redemption")
	u.RateLimit.PrimaryWindow = nil
	u.AdditionalRateLimits = []proxy.WhamAdditionalRateLimit{{RateLimit: &proxy.WhamRateLimitInfo{PrimaryWindow: &proxy.WhamUsageWindow{UsedPercent: 100, LimitWindowSeconds: 604800, ResetAt: reset}}}}
	_, ok = exhaustedResetCredit7dWindow(u, now)
	require.False(t, ok, "model-specific windows cannot trigger parent reset")
}

func weeklyResetFixture(t *testing.T) (*Handler, int64, *proxy.WhamUsage, *atomic.Int32) {
	t.Helper()
	db := newTestAdminDB(t)
	ctx := context.Background()
	id, err := db.InsertAccountWithCredentials(ctx, "native", map[string]interface{}{"email": "reset@example.test", "account_id": "workspace-reset", "access_token": "native-at", "plan_type": "plus"}, "http://fixed.example:8080")
	require.NoError(t, err)
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2})
	t.Cleanup(store.Stop)
	u := &proxy.WhamUsage{PlanType: "plus"}
	u.RateLimit.PrimaryWindow = &proxy.WhamUsageWindow{UsedPercent: 100, LimitWindowSeconds: 18000, ResetAt: time.Now().Add(time.Hour).Unix()}
	u.RateLimit.SecondaryWindow = &proxy.WhamUsageWindow{UsedPercent: 100, LimitWindowSeconds: 604800, ResetAt: time.Now().Add(24 * time.Hour).Unix()}
	calls := &atomic.Int32{}
	h := &Handler{db: db, store: store, probeUsage: func(context.Context, *auth.Account) error { return nil }}
	t.Cleanup(h.WaitAutoResetCredits)
	h.queryWeeklyResetUsage = func(_ context.Context, a *auth.Account, p string) (*proxy.WhamUsage, *http.Response, error) {
		require.Equal(t, "native-at", a.GetAccessToken())
		require.Equal(t, "http://fixed.example:8080", p)
		return u, nil, nil
	}
	h.queryResetCredits = func(context.Context, *auth.Account, string) (*proxy.WhamResetCreditsList, *http.Response, error) {
		return &proxy.WhamResetCreditsList{AvailableCount: 2}, nil, nil
	}
	h.consumeResetCredit = func(_ context.Context, a *auth.Account, p, key string) (*proxy.WhamResetResult, *http.Response, error) {
		require.Equal(t, "native-at", a.GetAccessToken())
		require.Equal(t, "http://fixed.example:8080", p)
		require.NotEmpty(t, key)
		calls.Add(1)
		return &proxy.WhamResetResult{WindowsReset: 2}, nil, nil
	}
	return h, id, u, calls
}

func TestAutoReset7dOptInLazyLoadingAndDurableDedup(t *testing.T) {
	h, id, u, calls := weeklyResetFixture(t)
	ctx := context.Background()
	consumed, err := h.autoResetCredits7dForAccount(ctx, id)
	require.NoError(t, err)
	require.False(t, consumed)
	require.Zero(t, calls.Load())
	require.NoError(t, h.db.UpdateCredentials(ctx, id, map[string]interface{}{database.AutoResetCredits7dKey: true}))
	u.RateLimit.SecondaryWindow.UsedPercent = 20
	consumed, err = h.autoResetCredits7dForAccount(ctx, id)
	require.NoError(t, err)
	require.False(t, consumed, "5h at 100% must not consume")
	u.RateLimit.SecondaryWindow.UsedPercent = 100
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := h.autoResetCredits7dForAccount(ctx, id)
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	require.EqualValues(t, 1, calls.Load())
	h.resetCreditLastSuccess.Clear()
	h.resetCreditSuccessfulIDs.Clear()
	consumed, err = h.autoResetCredits7dForAccount(ctx, id)
	require.NoError(t, err)
	require.False(t, consumed)
	require.EqualValues(t, 1, calls.Load(), "persisted success must prevent a second card after in-memory state is lost")
	row, err := h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.NotEmpty(t, row.GetCredential(autoResetCredits7dLastID))
}

func TestAutoReset7dErrorsSwitchOffAndRetryIdentity(t *testing.T) {
	t.Run("429", func(t *testing.T) {
		h, id, _, calls := weeklyResetFixture(t)
		ctx := context.Background()
		require.NoError(t, h.db.UpdateCredentials(ctx, id, map[string]interface{}{database.AutoResetCredits7dKey: true}))
		h.queryWeeklyResetUsage = func(context.Context, *auth.Account, string) (*proxy.WhamUsage, *http.Response, error) {
			return nil, &http.Response{StatusCode: 429, Body: io.NopCloser(strings.NewReader(`{"error":"busy"}`))}, fmt.Errorf("429")
		}
		_, err := h.autoResetCredits7dForAccount(ctx, id)
		require.Error(t, err)
		require.Zero(t, calls.Load())
	})
	t.Run("switch-off", func(t *testing.T) {
		h, id, _, calls := weeklyResetFixture(t)
		ctx := context.Background()
		require.NoError(t, h.db.UpdateCredentials(ctx, id, map[string]interface{}{database.AutoResetCredits7dKey: true}))
		h.queryResetCredits = func(context.Context, *auth.Account, string) (*proxy.WhamResetCreditsList, *http.Response, error) {
			require.NoError(t, h.db.UpdateCredentials(ctx, id, map[string]interface{}{database.AutoResetCredits7dKey: false}))
			return &proxy.WhamResetCreditsList{AvailableCount: 2}, nil, nil
		}
		consumed, err := h.autoResetCredits7dForAccount(ctx, id)
		require.NoError(t, err)
		require.False(t, consumed)
		require.Zero(t, calls.Load())
	})
	t.Run("retry-same-key", func(t *testing.T) {
		h, id, _, _ := weeklyResetFixture(t)
		ctx := context.Background()
		require.NoError(t, h.db.UpdateCredentials(ctx, id, map[string]interface{}{database.AutoResetCredits7dKey: true}))
		var keys []string
		h.consumeResetCredit = func(_ context.Context, _ *auth.Account, _, key string) (*proxy.WhamResetResult, *http.Response, error) {
			keys = append(keys, key)
			if len(keys) == 1 {
				return nil, nil, fmt.Errorf("response lost")
			}
			return &proxy.WhamResetResult{WindowsReset: 2}, nil, nil
		}
		_, err := h.autoResetCredits7dForAccount(ctx, id)
		require.Error(t, err)
		consumed, err := h.autoResetCredits7dForAccount(ctx, id)
		require.NoError(t, err)
		require.True(t, consumed)
		require.Len(t, keys, 2)
		require.Equal(t, keys[0], keys[1])
	})
}

func TestAutoReset7dScanDoesNotRequireExpiryAutomation(t *testing.T) {
	h, id, _, calls := weeklyResetFixture(t)
	require.NoError(t, h.db.UpdateCredentials(context.Background(), id, map[string]interface{}{database.AutoResetCredits7dKey: true}))
	require.Nil(t, h.store.FindByID(id), "fixture begins in lazy/unloaded state")
	stats := h.runAutoResetCredits7dScan(context.Background())
	require.True(t, stats.Enabled)
	require.Equal(t, 1, stats.Consumed)
	require.Zero(t, stats.Failed)
	require.EqualValues(t, 1, calls.Load())
}

func TestAutoReset7dProMaxPlansAndAuthoritativeUsage(t *testing.T) {
	for _, tc := range []struct {
		stored, upstream string
		want             int
	}{
		{"promax", "promax", 1},
		{"plus", "promax", 1},
		{"promax", "pro", 1},
		{" PRO-MAX ", "pro_max", 1},
		{"prolite", "prolite", 1},
		{"promax", "free", 0},
		{"free", "promax", 0},
		{"promax-unknown", "promax", 0},
	} {
		t.Run(tc.stored+"/"+tc.upstream, func(t *testing.T) {
			h, id, usage, calls := weeklyResetFixture(t)
			usage.PlanType = tc.upstream
			require.NoError(t, h.db.UpdateCredentials(t.Context(), id, map[string]interface{}{
				"plan_type": tc.stored, database.AutoResetCredits7dKey: true,
			}))
			stats := h.runAutoResetCredits7dScan(t.Context())
			require.Equal(t, 1, stats.Scanned)
			require.Zero(t, stats.Failed)
			require.Equal(t, tc.want, stats.Consumed)
			require.EqualValues(t, tc.want, calls.Load())
			// Losing process-local state must not consume another card for the
			// same weekly window, including the newly supported plan variants.
			h.weeklyResetLastCheck.Clear()
			h.resetCreditLastSuccess.Clear()
			h.resetCreditSuccessfulIDs.Clear()
			stats = h.runAutoResetCredits7dScan(t.Context())
			require.Zero(t, stats.Consumed)
			require.EqualValues(t, tc.want, calls.Load())
		})
	}
}

func TestAutoReset7dProMaxKeepsOptInAndWindowRequirements(t *testing.T) {
	h, id, usage, calls := weeklyResetFixture(t)
	usage.PlanType = "promax"
	require.NoError(t, h.db.UpdateCredentials(t.Context(), id, map[string]interface{}{"plan_type": "promax"}))
	consumed, err := h.autoResetCredits7dForAccount(t.Context(), id)
	require.NoError(t, err)
	require.False(t, consumed, "disabled automation must not redeem")
	require.NoError(t, h.db.UpdateCredentials(t.Context(), id, map[string]interface{}{database.AutoResetCredits7dKey: true}))
	usage.RateLimit.SecondaryWindow.UsedPercent = 99
	consumed, err = h.autoResetCredits7dForAccount(t.Context(), id)
	require.NoError(t, err)
	require.False(t, consumed, "a full 5h window must not authorize weekly redemption")
	require.Zero(t, calls.Load())
	usage.RateLimit.SecondaryWindow.UsedPercent = 100
	consumed, err = h.autoResetCredits7dForAccount(t.Context(), id)
	require.NoError(t, err)
	require.True(t, consumed)
	require.EqualValues(t, 1, calls.Load())
}
