package proxy

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func (f *nativeSessionFixture) pendingRequest(t *testing.T) *gin.Context {
	t.Helper()
	body := f.body(t, "history")
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/responses", bytes.NewReader(body))
	c.Request.Header = f.headers()
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Set(ingressRequestBodyContextKey, body)
	f.h.bindCodexIdentityClaims(c)
	beginDispatchSelection(c)
	usageRequestDiagnosticState(c).Resolved = &usageRequestResolution{ThreadSource: "user", RequestKind: "turn", Stable: true}
	require.Nil(t, f.h.configureSessionModelAffinity(c, requestSessionIdentity{stableIdentity: true, affinityID: f.thread}, f.key, "gpt-6.3-astra", "gpt-6.3-astra", false, body))
	d := usageRequestDiagnosticState(c).AccountFailover
	require.NotNil(t, d)
	require.Equal(t, "pending", d.Result)
	return c
}

func TestNativeCapabilitySessionConcurrentSwitch(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	for _, binding := range []string{"live", "restored", "persistent_only"} {
		t.Run(binding, func(t *testing.T) {
			f := newNativeSessionFixture(t, binding)
			f.disable()
			const n = 8
			requests := make([]*gin.Context, n)
			for i := range requests {
				requests[i] = f.pendingRequest(t)
			}
			start := make(chan struct{})
			var count atomic.Int32
			var stale atomic.Int32
			var wg sync.WaitGroup
			for _, c := range requests {
				wg.Go(func() {
					<-start
					a, _, handled := f.h.takeSessionAccountFailover(c.Request.Context(), f.key, 7, nil, codexRouteAccountFilter(c, nil), dispatchPolicyForModel("gpt-6.3-astra"))
					if a != nil {
						f.h.store.Release(a)
						if a == f.target && handled {
							count.Add(1)
						}
					} else if handled && usageRequestDiagnosticState(c).AccountFailover.BlockReason == "ownership_changed" {
						stale.Add(1)
					}
				})
			}
			close(start)
			wg.Wait()
			require.EqualValues(t, 1, count.Load())
			require.EqualValues(t, n-1, stale.Load())
			require.Empty(t, f.native.snapshot())
			f.checkOwner(t, f.target.ID(), f.generation+1)
			w, _ := f.turn(t, "disabled")
			require.Equal(t, 200, w.Code, w.Body.String())
			require.Len(t, f.native.snapshot(), 1)
			f.checkOwner(t, f.target.ID(), f.generation+1)
		})
	}
}

func TestNativeCapabilitySessionRechecksAuthorization(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	for _, mode := range []string{"denied", "cooled", "canceled", "no_capacity"} {
		t.Run(mode, func(t *testing.T) {
			f := newNativeSessionFixture(t, "restored")
			f.disable()
			c := f.pendingRequest(t)
			ctx, cancel := context.WithCancel(c.Request.Context())
			defer cancel()
			switch mode {
			case "denied":
				f.h.store.ApplyAccountAllowedAPIKeys(f.target.ID(), []int64{56})
			case "cooled":
				f.h.store.MarkNativeCapabilityCooldown(f.target, time.Minute, "test")
			case "canceled":
				cancel()
			case "no_capacity":
				f.h.store.ApplyAccountSessionCapacity(f.target.ID(), true, 1, 120)
				require.True(t, f.h.store.AdmitAccountSession(f.target, "unrelated", time.Now()))
			}
			a, _, handled := f.h.takeSessionAccountFailover(ctx, f.key, 7, nil, codexRouteAccountFilter(c, nil), dispatchPolicyForModel("gpt-6.3-astra"))
			if a != nil {
				f.h.store.Release(a)
			}
			require.True(t, handled)
			require.Nil(t, a)
			require.Empty(t, f.native.snapshot())
			f.checkOwner(t, f.old.ID(), f.generation)
		})
	}
}

func TestNativeCapabilitySessionBorrowConstraints(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	for _, mode := range []string{"continuation", "pinned", "related", "excluded", "filtered", "wrong-key", "busy", "canceled", "owner-full", "owner-cold-window", "new_live_binding", "cooldown_over"} {
		t.Run(mode, func(t *testing.T) {
			f := newNativeSessionFixture(t, "restored")
			f.h.store.MarkNativeCapabilityCooldown(f.old, time.Minute, "test")
			trace := &auth.SelectionTrace{}
			key := f.key
			policy := auth.DispatchPolicyStandard.WithModel("gpt-6.3-astra").WithSIWCIdentity(t.Context(), "unit", f.thread, "").WithSIWCSessionOwner(f.old.ID(), true)
			exclude := map[int64]bool{}
			filter := func(a *auth.Account) bool { return a.CodexNativeCapabilityEligible(time.Now()) && mode != "filtered" }
			switch mode {
			case "pinned":
				trace.PinAccount(f.old.ID())
			case "related":
				key = auth.RelatedSessionAffinityKey(key)
			case "excluded":
				exclude[f.target.ID()] = true
			case "wrong-key":
				f.h.store.ApplyAccountAllowedAPIKeys(f.target.ID(), []int64{12})
			case "busy":
				limit := int64(1)
				require.True(t, f.h.store.ApplyAccountSchedulerOverridePatch(f.target.ID(), false, nil, true, &limit, nil))
				held := f.h.store.TakePreferredAccountWithDispatch(f.target.ID(), 7, nil, nil, policy)
				require.Same(t, f.target, held)
				defer f.h.store.Release(held)
			case "owner-full", "owner-cold-window":
				f.h.store.ApplyAccountSessionCapacity(f.old.ID(), true, 1, 120)
				if mode == "owner-full" {
					require.True(t, f.h.store.AdmitAccountSession(f.old, "other", time.Now()))
				}
			case "new_live_binding":
				f.h.store.BindSessionAffinity(f.key, f.target, "")
			case "cooldown_over":
				f.h.store.ClearNativeCapabilityCooldown(f.old)
			}
			var a *auth.Account
			var guard auth.SessionAffinityGuard
			switch mode {
			case "continuation":
				a, _, guard = f.h.store.NextForContinuationWithDispatchGuard(key, 7, exclude, filter, policy, trace)
			case "canceled":
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				a, _, guard = f.h.store.WaitForSessionAvailableWithDispatchGuard(ctx, key, time.Second, 7, exclude, filter, policy, trace)
			default:
				a, _, guard = f.h.store.NextForSessionWithDispatchGuard(key, 7, exclude, filter, policy, trace)
			}
			if a != nil {
				f.h.store.Release(a)
			}
			if mode == "owner-cold-window" {
				require.Same(t, f.target, a)
				require.Equal(t, f.old.ID(), guard.PreservedAccountID())
				// Capacity is committed only at actual request admission.
				w, _ := f.turn(t, "history")
				require.Equal(t, 200, w.Code, w.Body.String())
				id, _ := f.h.store.AccountSessionAccountID(f.key, time.Now())
				require.Equal(t, f.old.ID(), id)
				used, _ := f.h.store.AccountSessionSlotCounts(f.target.ID(), time.Now())
				require.Zero(t, used)
			} else {
				require.False(t, guard.PreservesExisting())
				switch mode {
				case "new_live_binding":
					require.Same(t, f.target, a)
				case "cooldown_over":
					require.Same(t, f.old, a)
				default:
					require.Nil(t, a)
				}
			}
			expected := f.old.ID()
			if mode == "new_live_binding" {
				expected = f.target.ID()
			}
			current, found := f.h.store.SessionAffinityAccountID(f.key)
			require.True(t, found)
			require.Equal(t, expected, current)
		})
	}
}

func TestNativeCapabilitySessionRepeated429(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	f := newNativeSessionFixture(t, "restored")
	f.disable()
	for i := int64(0); i < 2; i++ {
		a := makeRefundCapabilityAccount(9611 + i)
		a.AccountID = NewUpstreamSessionUUID()
		f.h.store.AddAccount(a)
	}
	f.native.responder = func(n int, token string, w http.ResponseWriter, r *http.Request, b []byte) {
		if n <= 2 {
			nativeSessionLimitFirst(1, token, w, r, b)
			return
		}
		writeNativeCapSSE(w, "resp_restart", "default", "ok")
	}
	w, _ := f.turn(t, "pair")
	require.Equal(t, 200, w.Code, w.Body.String())
	seen := map[string]bool{}
	for _, req := range f.native.snapshot() {
		require.False(t, seen[req.Token], "already rejected")
		seen[req.Token] = true
		require.Contains(t, string(req.Body), "Tuesday")
	}
	require.Len(t, seen, 3)
	rec := f.record(t)
	require.Equal(t, fmt.Sprintf("native-at-%d", rec.AccountID), f.native.snapshot()[0].Token)
	f.checkOwner(t, rec.AccountID, 3)
}

func TestNativeCapabilitySessionConcurrentBorrow(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	f := newNativeSessionFixture(t, "restored")
	f.h.store.MarkNativeCapabilityCooldown(f.old, time.Minute, "test")
	for _, a := range []*auth.Account{f.old, f.target} {
		f.h.store.ApplyAccountSessionCapacity(a.ID(), true, 2, 120)
	}
	require.True(t, f.h.store.AdmitAccountSession(f.old, f.key, time.Now()))
	p := auth.DispatchPolicyStandard.WithModel("gpt-6.3-astra").WithSIWCIdentity(t.Context(), "unit", f.thread, "").WithSIWCSessionOwner(f.old.ID(), true)
	filter := func(a *auth.Account) bool { return a.CodexNativeCapabilityEligible(time.Now()) }
	var successes, wrong atomic.Int64
	var wg sync.WaitGroup
	const n = 12
	for range n {
		wg.Go(func() {
			for range 50 {
				a, _, g := f.h.store.NextForSessionWithDispatchGuard(f.key, 7, nil, filter, p, &auth.SelectionTrace{})
				if a == nil {
					continue
				}
				if a != f.target || g.PreservedAccountID() != f.old.ID() {
					wrong.Add(1)
				}
				f.h.store.BindSessionAffinityWithGuard(f.key, a, "", g)
				f.h.store.ReleaseForSessionWithGuard(a, f.key, g)
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	require.Positive(t, successes.Load())
	require.Zero(t, wrong.Load())
	f.checkOwner(t, f.old.ID(), f.generation)
	used, _ := f.h.store.AccountSessionSlotCounts(f.target.ID(), time.Now())
	require.Zero(t, used)
	t.Logf("attempts=%d successful=%d wrong=%d", n*50, successes.Load(), wrong.Load())
}

type nativeSessionCountingCache struct {
	cache.TokenCache
	reads atomic.Int32
}

func (m *nativeSessionCountingCache) GetSessionAffinity(ctx context.Context, key string) (cache.SessionAffinityBinding, bool, error) {
	m.reads.Add(1)
	return m.TokenCache.GetSessionAffinity(ctx, key)
}

// An entry can exist only in the shared cache after restarting one replica.
// Compare with regular affinity lookup to catch duplicate remote reads.
func TestNativeCapabilitySessionSharedAffinity(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	const key = "shared-root"
	for _, mode := range []string{"regular", "eligible", "cooldown", "native_disabled", "primary_window", "candidate_denied", "model_mismatch"} {
		t.Run(mode, func(t *testing.T) {
			cacheStore := &nativeSessionCountingCache{TokenCache: cache.NewMemory(1)}
			defer cacheStore.Close()
			s := auth.NewStore(nil, cacheStore, &database.SystemSettings{MaxConcurrency: 3})
			defer s.Stop()
			s.SetAffinityMode(auth.AffinityModeStrict)
			owner, alt := makeRefundCapabilityAccount(9011), makeRefundCapabilityAccount(9012)
			if mode == "native_disabled" {
				owner.CodexCapabilityFallbackEnabled = false
			}
			s.AddAccounts([]*auth.Account{owner, alt})
			if mode != "regular" && mode != "eligible" {
				s.MarkNativeCapabilityCooldown(owner, time.Minute, "test")
			}
			if mode == "candidate_denied" {
				s.ApplyAccountAllowedAPIKeys(alt.ID(), []int64{9})
			}
			if mode == "primary_window" {
				s.ApplyAccountSessionCapacity(owner.ID(), true, 2, 120)
				require.True(t, s.AdmitAccountSession(owner, key, time.Now()))
			}
			require.NoError(t, cacheStore.SetSessionAffinity(t.Context(), key, cache.SessionAffinityBinding{AccountID: owner.ID()}, time.Minute))
			trace := &auth.SelectionTrace{}
			if mode == "model_mismatch" {
				trace.SetSessionModelFilter(func(a *auth.Account) bool { return a == alt })
			}
			native := mode != "regular"
			p := auth.DispatchPolicyStandard.WithModel("gpt-6.3-astra").WithSIWCIdentity(t.Context(), "subject", key, "").WithSIWCSessionOwner(alt.ID(), native)
			filter := func(a *auth.Account) bool { return !native || a.CodexNativeCapabilityEligible(time.Now()) }
			a, url, g := s.NextForSessionWithDispatchGuard(key, 7, nil, filter, p, trace)
			lookups := cacheStore.reads.Load()
			if a != nil {
				s.BindSessionAffinityWithGuard(key, a, url, g)
				s.ReleaseForSessionWithGuard(a, key, g)
			}
			switch mode {
			case "candidate_denied", "model_mismatch":
				require.Nil(t, a)
			case "regular", "eligible":
				require.Same(t, owner, a)
				require.False(t, g.PreservesExisting())
			default:
				require.Same(t, alt, a)
				require.Equal(t, owner.ID(), g.PreservedAccountID())
			}
			// The strict selector already reads the window index and shared affinity.
			require.LessOrEqual(t, lookups, int32(2))
			current, ok, err := cacheStore.GetSessionAffinity(t.Context(), key)
			require.NoError(t, err)
			require.True(t, ok)
			require.Equal(t, owner.ID(), current.AccountID)
			require.Zero(t, owner.GetActiveRequests())
			require.Zero(t, alt.GetActiveRequests())
		})
	}
}

func TestNativeCapabilitySessionBorrowAdmissionChange(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	for _, mode := range []string{"cooldown", "key_revoked", "owner_changed", "window_full", "owner_revoked"} {
		t.Run(mode, func(t *testing.T) {
			f := newNativeSessionFixture(t, "restored")
			f.h.store.MarkNativeCapabilityCooldown(f.old, time.Minute, "test")
			body := f.body(t, "history")
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/responses", bytes.NewReader(body))
			c.Request.Header = f.headers()
			c.Set(contextAPIKeyID, int64(7))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
			beginDispatchSelection(c)
			bindNativeCapabilityRequest(f.h, c, "gpt-6.3-astra", "gpt-6.3-astra", body, false)
			switch mode {
			case "cooldown":
				f.h.store.MarkNativeCapabilityCooldown(f.target, time.Minute, "test")
			case "key_revoked":
				f.h.store.ApplyAccountAllowedAPIKeys(f.target.ID(), []int64{9})
			case "owner_revoked":
				f.h.store.ApplyAccountAllowedAPIKeys(f.old.ID(), []int64{9})
			case "owner_changed":
				f.h.store.BindSessionAffinity(f.key, f.target, "")
			case "window_full":
				f.h.store.ApplyAccountSessionCapacity(f.old.ID(), true, 1, 120)
				require.True(t, f.h.store.AdmitAccountSession(f.old, "another", time.Now()))
			}
			status, blocked := f.h.checkResponseSessionAdmission(c, body, f.target, f.key, 0, auth.PreserveSessionAffinity(f.old.ID()))
			require.True(t, blocked)
			require.NotEmpty(t, status.AdmissionCode)
			require.NotEqual(t, "session_model_unavailable", string(status.AdmissionCode))
			require.Equal(t, f.generation, f.record(t).FailoverCount)
			require.Empty(t, f.native.snapshot())
		})
	}
}
