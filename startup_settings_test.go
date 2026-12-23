package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

type startupDBFixture struct {
	read                 func() (*database.SystemSettings, error)
	initErr, cooldownErr error
	initialized          int
}

func (f *startupDBFixture) GetSystemSettings(context.Context) (*database.SystemSettings, error) {
	return f.read()
}
func (f *startupDBFixture) InitializeSystemSettings(context.Context, *database.SystemSettings) error {
	f.initialized++
	return f.initErr
}
func (f *startupDBFixture) GetModelCooldownSettings(context.Context) (database.ModelCooldownSettings, error) {
	return database.DefaultModelCooldownSettings(), f.cooldownErr
}

func TestStartupSettingsRetryNeverInitializesAfterReadError(t *testing.T) {
	n := 0
	f := &startupDBFixture{read: func() (*database.SystemSettings, error) {
		n++
		if n == 1 {
			return &database.SystemSettings{MaxConcurrency: 2}, fmt.Errorf("partial row: %w", &pgconn.PgError{Code: "53300", Message: "too many clients already"})
		}
		return &database.SystemSettings{MaxConcurrency: 15, SIWCWSMaxConnections: 10000, RedisPoolSize: 512, PgMaxConns: 500}, nil
	}}
	got, err := loadStartupSettings(t.Context(), f, false)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Zero(t, f.initialized)
	require.Equal(t, 15, got.MaxConcurrency)
	require.Equal(t, 10000, got.SIWCWSMaxConnections)
	require.Equal(t, 512, got.RedisPoolSize)
	require.Equal(t, 500, got.PgMaxConns)
}
func TestStartupSettingsNeverAcceptsAnUnverifiedRow(t *testing.T) {
	fatal := errors.New("private example, never log this")
	for _, tc := range []struct {
		name                 string
		read, init, cooldown error
		existing             bool
		writes               int
	}{
		{"decode_failure", fatal, nil, nil, false, 0},
		{"empty_managed_db", nil, nil, nil, true, 0},
		{"bootstrap_failed", nil, fatal, nil, false, 1},
		{"empty_readback", nil, nil, nil, false, 1},
		{"cooldown_query_failed", nil, nil, fatal, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &startupDBFixture{initErr: tc.init, cooldownErr: tc.cooldown, read: func() (*database.SystemSettings, error) {
				if tc.cooldown != nil {
					return initialSystemSettings(), nil
				}
				return nil, tc.read
			}}
			got, err := loadStartupSettings(t.Context(), f, tc.existing)
			require.Error(t, err)
			require.Nil(t, got)
			require.Equal(t, tc.writes, f.initialized)
			require.NotContains(t, startupFailureKind(err), "private example")
		})
	}
}
func TestStartupSettingsReadBackWinner(t *testing.T) {
	n := 0
	f := &startupDBFixture{read: func() (*database.SystemSettings, error) {
		n++
		if n == 1 {
			return nil, nil
		}
		return &database.SystemSettings{MaxConcurrency: 17, SIWCWSMaxConnections: 7823}, nil
	}}
	got, err := loadStartupSettings(t.Context(), f, false)
	require.NoError(t, err)
	require.Equal(t, 1, f.initialized)
	require.Equal(t, 7823, got.SIWCWSMaxConnections)
}
func TestStartupRetryCancellationAndDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer cancel()
	f := &startupDBFixture{read: func() (*database.SystemSettings, error) { return nil, &pgconn.PgError{Code: "53300"} }}
	s, err := loadStartupSettings(ctx, f, false)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Nil(t, s)
	require.Zero(t, f.initialized)
	c, stop := context.WithCancel(t.Context())
	stop()
	require.ErrorIs(t, retryStartup(c, "canceled", func(context.Context) error { t.Fatal("attempt after cancellation"); return nil }), context.Canceled)
	require.False(t, transientStartupError(&pgconn.PgError{Code: "28P01"}))
	require.False(t, transientStartupError(&pgconn.PgError{Code: "42703"}))
	require.True(t, transientStartupError(&pgconn.PgError{Code: "57P03"}))
	require.True(t, transientStartupError(fmt.Errorf("read: %w", context.DeadlineExceeded)))
}

func TestSettingsReadinessNoFallbackOrLiveMutation(t *testing.T) {
	saved := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(saved) })
	db, err := database.New("sqlite", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	// An existing deployment cannot silently create defaults in the wrong schema.
	got, err := loadStartupSettings(t.Context(), db, true)
	require.ErrorIs(t, err, errMissingSystemSettings)
	require.Nil(t, got)
	empty, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.Nil(t, empty)
	s, err := loadStartupSettings(t.Context(), db, false)
	require.NoError(t, err)
	require.Equal(t, 2, s.MaxConcurrency)
	s.MaxConcurrency = 15
	s.SIWCWSMaxConnections = 10000
	s.SIWCTransportQueueTimeoutSeconds = 20
	s.PgMaxConns = 500
	s.RedisPoolSize = 512
	s.StreamFlushPolicy = "coalesce"
	s.StreamFlushIntervalMS = 100
	s.UsageLogMode = database.UsageLogModeErrors
	s.FirstTokenMode = "loose"
	s.CodexEarlySSEPassthroughEnabled = true
	require.NoError(t, db.UpdateSystemSettings(t.Context(), s))
	loaded, err := loadStartupSettings(t.Context(), db, true)
	require.NoError(t, err)
	tc := cache.NewMemory(loaded.RedisPoolSize)
	t.Cleanup(func() { _ = tc.Close() })
	store := auth.NewStore(nil, tc, loaded)
	t.Cleanup(store.Stop)
	db.SetUsageLogConfig(loaded.UsageLogMode, loaded.UsageLogBatchSize, loaded.UsageLogFlushIntervalSeconds)
	db.SetUsageMeteringEnabled(loaded.UsageMeteringEnabled)
	proxy.ApplyRuntimeSettingsFromSystem(loaded)
	r := settingsReadiness{db: db, accounts: store, cache: tc}
	probe := func(peer string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/readyz", nil)
		c.Request.RemoteAddr = peer
		c.Request.Header.Set("X-Forwarded-For", "127.0.0.1")
		r.serve(c)
		return w
	}
	require.Equal(t, 404, probe("192.0.2.2:5555").Code)
	require.Equal(t, 404, probe("bogus").Code)
	require.Equal(t, "ready", probe("127.0.0.1:5000").Body.String())
	require.Equal(t, 200, probe("[::1]:5000").Code)
	for _, tc := range []struct {
		name string
		edit func(*database.SystemSettings)
	}{
		{"account", func(x *database.SystemSettings) { x.MaxConcurrency++ }},
		{"plus_cache_session", func(x *database.SystemSettings) { x.PlusSharedCacheSessionEnabled = !x.PlusSharedCacheSessionEnabled }},
		{"retry", func(x *database.SystemSettings) { x.MaxRateLimitRetries++ }},
		{"redis", func(x *database.SystemSettings) { x.RedisPoolSize++ }},
		{"logs", func(x *database.SystemSettings) { x.UsageLogMode = "full" }},
		{"sse", func(x *database.SystemSettings) { x.CodexEarlySSEPassthroughEnabled = false }},
		{"flush", func(x *database.SystemSettings) { x.StreamFlushIntervalMS++ }},
		{"ws", func(x *database.SystemSettings) { x.SIWCWSMaxConnections = 256 }},
		{"timeout", func(x *database.SystemSettings) { x.SIWCTransportQueueTimeoutSeconds = 5 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := *loaded
			tc.edit(&changed)
			require.NoError(t, db.UpdateSystemSettings(t.Context(), &changed))
			w := probe("127.0.0.1:5000")
			require.Equal(t, 503, w.Code)
			require.Equal(t, "unavailable", w.Body.String())
			require.Equal(t, 10000, proxy.CurrentRuntimeSettings().SIWCWSMaxConnections)
			require.Equal(t, 15, store.GetMaxConcurrency())
			require.NoError(t, db.UpdateSystemSettings(t.Context(), loaded))
			require.Equal(t, 200, probe("127.0.0.1:5000").Code)
		})
	}
	r.cache = failedReadinessCache{TokenCache: tc}
	w := probe("127.0.0.1:5000")
	require.Equal(t, 503, w.Code)
	require.Equal(t, "unavailable", w.Body.String())
	r.cache = tc
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Equal(t, "settings_unavailable", r.check(ctx))
}

type failedReadinessCache struct{ cache.TokenCache }

func (failedReadinessCache) Ping(context.Context) error { return errors.New("private cache address") }

func TestStartupPoliciesAndLiveReloadOnReadFailure(t *testing.T) {
	priorD, priorC := proxy.CurrentAntiDistillationConfig(), proxy.CurrentAntiCyberConfig()
	t.Cleanup(func() { proxy.UpdateAntiDistillationConfig(priorD); proxy.UpdateAntiCyberConfig(priorC) })
	db, err := database.New("sqlite", ":memory:")
	require.NoError(t, err)
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = db.Close()
		}
	})
	ctx := t.Context()
	require.NoError(t, db.InitializeSystemSettings(ctx, initialSystemSettings()))
	require.NoError(t, db.UpdateAntiDistillationSettings(ctx, true, "{}"))
	require.NoError(t, db.UpdateAntiCyberSettings(ctx, true, "{}"))
	distill, cyber, err := loadStartupPolicies(ctx, db)
	require.NoError(t, err)
	require.True(t, distill.enabled)
	require.True(t, cyber.enabled)
	require.NoError(t, db.UpdateAntiCyberSettings(ctx, false, "not-json"))
	_, _, err = loadStartupPolicies(ctx, db)
	require.Error(t, err)
	require.Equal(t, "invalid configuration JSON", startupFailureKind(err))
	require.Same(t, cyber, syncAntiCyberSettings(ctx, db, cyber))
	require.NoError(t, db.UpdateAntiDistillationSettings(ctx, false, "not-json"))
	_, _, err = loadStartupPolicies(ctx, db)
	require.Error(t, err)
	require.Same(t, distill, syncAntiDistillationSettings(ctx, db, distill))
	require.True(t, proxy.CurrentAntiDistillationConfig().Enabled)
	require.True(t, proxy.CurrentAntiCyberConfig().Enabled)
	err = db.Close()
	closed = true
	require.NoError(t, err)
	_, _, err = loadStartupPolicies(ctx, db)
	require.Error(t, err)
	require.Same(t, distill, syncAntiDistillationSettings(ctx, db, distill))
	require.Same(t, cyber, syncAntiCyberSettings(ctx, db, cyber))
}
