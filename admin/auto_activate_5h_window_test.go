package admin

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
)

func TestDefaultRuntimeSettingsAutoActivate5hDisabled(t *testing.T) {
	if proxy.DefaultRuntimeSettings().AutoActivate5hWindowEnabled {
		t.Fatal("AutoActivate5hWindowEnabled = true, want false")
	}
}

func TestRunAutoActivate5hScanDisabledDoesNotRequest(t *testing.T) {
	previous := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previous) })
	proxy.ApplyRuntimeSettings(proxy.DefaultRuntimeSettings())

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1, TestModel: "gpt-5.4"})
	now := time.Date(2026, 8, 27, 4, 0, 0, 0, time.UTC)
	account := eligibleActivate5hAccount(11, now)
	store.AddAccount(account)

	var called atomic.Int32
	handler := &Handler{
		store: store,
		activate5hWindow: func(context.Context, *auth.Account) error {
			called.Add(1)
			return nil
		},
	}

	stats := handler.runAutoActivate5hScan(context.Background(), now)
	if stats.Enabled || stats.Activated != 0 || called.Load() != 0 {
		t.Fatalf("disabled scan stats=%+v called=%d", stats, called.Load())
	}
}

func TestRunAutoActivate5hScanActivatesOncePerWindow(t *testing.T) {
	previous := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previous) })
	settings := proxy.DefaultRuntimeSettings()
	settings.AutoActivate5hWindowEnabled = true
	proxy.ApplyRuntimeSettings(settings)

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1, TestModel: "gpt-5.4"})
	now := time.Date(2026, 8, 27, 4, 0, 0, 0, time.UTC)
	account := eligibleActivate5hAccount(12, now)
	store.AddAccount(account)

	var called atomic.Int32
	handler := &Handler{
		store: store,
		activate5hWindow: func(context.Context, *auth.Account) error {
			called.Add(1)
			return nil
		},
	}

	first := handler.runAutoActivate5hScan(context.Background(), now)
	if !first.Enabled || first.Scanned != 1 || first.Candidates != 1 || first.Activated != 1 || first.Failed != 0 {
		t.Fatalf("first scan = %+v", first)
	}
	if called.Load() != 1 {
		t.Fatalf("activate calls = %d, want 1", called.Load())
	}
	if got := account.GetActivated5hResetAt(); got.Unix() != now.Add(-time.Minute).Unix() {
		t.Fatalf("activated reset = %s, want previous Reset5hAt", got)
	}

	second := handler.runAutoActivate5hScan(context.Background(), now)
	if second.Activated != 0 || called.Load() != 1 {
		t.Fatalf("second scan = %+v called=%d, want no repeat", second, called.Load())
	}
}

func TestRunAutoActivate5hScanSkipsUnavailableAndMissingWindow(t *testing.T) {
	previous := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previous) })
	settings := proxy.DefaultRuntimeSettings()
	settings.AutoActivate5hWindowEnabled = true
	proxy.ApplyRuntimeSettings(settings)

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1, TestModel: "gpt-5.4"})
	now := time.Date(2026, 8, 27, 4, 0, 0, 0, time.UTC)

	missing := &auth.Account{DBID: 13, AccessToken: "at", Status: auth.StatusReady, PlanType: "team"}
	errored := eligibleActivate5hAccount(14, now)
	errored.Status = auth.StatusError
	store.AddAccount(missing)
	store.AddAccount(errored)

	var called atomic.Int32
	handler := &Handler{
		store: store,
		activate5hWindow: func(context.Context, *auth.Account) error {
			called.Add(1)
			return nil
		},
	}

	stats := handler.runAutoActivate5hScan(context.Background(), now)
	if stats.Candidates != 0 || stats.Activated != 0 || called.Load() != 0 {
		t.Fatalf("skip scan = %+v called=%d", stats, called.Load())
	}
}

func eligibleActivate5hAccount(id int64, now time.Time) *auth.Account {
	account := &auth.Account{DBID: id, AccessToken: "at", UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCAccessToken: "sw-at", Status: auth.StatusReady, PlanType: "team"}
	account.SetUsageSnapshot5hAt(80, now.Add(-time.Minute), now.Add(-2*time.Hour))
	return account
}

func TestRunAutoActivate5hProbe429MarksAttemptedAndCapsCooldown(t *testing.T) {
	previous := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previous) })
	settings := proxy.DefaultRuntimeSettings()
	settings.AutoActivate5hWindowEnabled = true
	proxy.ApplyRuntimeSettings(settings)

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 5, TestConcurrency: 1, TestModel: "gpt-5.4"})
	t.Cleanup(store.Stop)
	now := time.Now()
	account := eligibleActivate5hAccount(21, now)
	store.AddAccount(account)

	var called atomic.Int32
	handler := &Handler{
		store: store,
		activate5hWindow: func(_ context.Context, acc *auth.Account) error {
			called.Add(1)
			// Simulate an old rolled estimate being applied by the probe path.
			acc.SetCooldownUntil(now.Add(5*time.Hour), auth.SIWCUsageLimitCooldownReason)
			store.CapSIWCUsageLimitCooldown(acc, now.Add(5*time.Hour)) // no-op sanity when within cap
			acc.SetCooldownUntil(now.Add(5*time.Hour), auth.SIWCUsageLimitCooldownReason)
			return errors.New("Responses 恢复探针未成功: The ChatGPT user has reached their Subscription Sharing usage limit. (code: subscription_sharing_usage_limit_exceeded)")
		},
	}

	first := handler.runAutoActivate5hScan(context.Background(), now)
	if first.Candidates != 1 || first.Activated != 0 || first.Failed != 1 || called.Load() != 1 {
		t.Fatalf("first scan = %+v called=%d", first, called.Load())
	}
	if got := account.GetActivated5hResetAt(); got.Unix() != now.Add(-time.Minute).Unix() {
		t.Fatalf("activated reset = %s, want expired Reset5hAt marked attempted", got)
	}
	_, until := account.GetCooldownSnapshot()
	if until.After(now.Add(31 * time.Minute)) {
		t.Fatalf("probe 429 cooldown = %s, want capped at <=30m", until)
	}

	// Even after the bounded cooldown expires, the same old Reset5hAt must not be probed again.
	second := handler.runAutoActivate5hScan(context.Background(), until.Add(time.Second))
	if second.Candidates != 0 || called.Load() != 1 {
		t.Fatalf("second scan = %+v called=%d, want no repeated probe for same window", second, called.Load())
	}
}

func TestRunAutoActivate5hTransientFailureBacksOff(t *testing.T) {
	previous := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previous) })
	settings := proxy.DefaultRuntimeSettings()
	settings.AutoActivate5hWindowEnabled = true
	proxy.ApplyRuntimeSettings(settings)

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 5, TestConcurrency: 1, TestModel: "gpt-5.4"})
	t.Cleanup(store.Stop)
	now := time.Now()
	account := eligibleActivate5hAccount(22, now)
	store.AddAccount(account)

	var called atomic.Int32
	handler := &Handler{
		store: store,
		activate5hWindow: func(context.Context, *auth.Account) error {
			called.Add(1)
			return errors.New("failed to get reader: received close frame: status = StatusInternalError")
		},
	}

	first := handler.runAutoActivate5hScan(context.Background(), now)
	if first.Failed != 1 || called.Load() != 1 {
		t.Fatalf("first scan = %+v called=%d", first, called.Load())
	}
	immediate := handler.runAutoActivate5hScan(context.Background(), now.Add(time.Minute))
	if immediate.Candidates != 0 || called.Load() != 1 {
		t.Fatalf("1m retry = %+v called=%d, want transient backoff", immediate, called.Load())
	}
	later := handler.runAutoActivate5hScan(context.Background(), now.Add(16*time.Minute))
	if later.Candidates != 1 || called.Load() != 2 {
		t.Fatalf("16m retry = %+v called=%d, want retry after backoff", later, called.Load())
	}
}

func TestShouldActivate5hWindowSkipsAlreadyRefreshedActiveWindow(t *testing.T) {
	now := time.Now()
	account := &auth.Account{DBID: 23, AccessToken: "at", UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCAccessToken: "sw-at", Status: auth.StatusReady, PlanType: "plus"}
	// WHAM already observed the new window (UsageUpdatedAt5h > Reset5hAt) with active usage.
	account.SetUsageSnapshot5hAt(12, now.Add(-10*time.Minute), now.Add(-5*time.Minute))
	if account.ShouldActivate5hWindow(now) {
		t.Fatal("window already active after reset must not trigger synthetic probe")
	}
	// WHAM observed 0% after reset: window has not started yet, so one activation is allowed.
	account.SetUsageSnapshot5hAt(0, now.Add(-10*time.Minute), now.Add(-5*time.Minute))
	if !account.ShouldActivate5hWindow(now) {
		t.Fatal("post-reset 0%% window should allow one activation probe")
	}
}
