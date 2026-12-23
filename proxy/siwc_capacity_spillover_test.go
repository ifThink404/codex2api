package proxy

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func spilloverOtherAccount(t *testing.T, e *siwcExecutor, db *database.DB) *auth.Account {
	t.Helper()
	v := &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_overflow", Subject: "overflow", Email: "overflow@example.test", AccessToken: "mock-at", RefreshToken: "mock-rt", ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
	fields, err := auth.SIWCCredentialFields(v)
	require.NoError(t, err)
	_, id, _, err := db.SaveNewSIWCAuthorization(t.Context(), &database.SIWCRecord{ID: "overflow", ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}, 0)
	require.NoError(t, err)
	require.NoError(t, e.store.LoadAccountByID(t.Context(), id))
	return e.store.FindByID(id)
}

func TestSIWCCapacityAdmissionRaceRotatesOrCancelsWithoutLeaks(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		t.Run(fmt.Sprint(blocked), func(t *testing.T) {
			e, a, mock, db := siwcMultiRuntime(t)
			h := NewHandler(e.store, db, nil, nil)
			other := spilloverOtherAccount(t, e, db)
			limit := int64(1)
			require.True(t, e.store.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &limit, nil))
			c := selectedAdmissionContext(t, e, "root", "leaf")
			ctx, cancel := context.WithTimeout(auth.WithSIWCCapacitySpillover(c.Request.Context()), 300*time.Millisecond)
			defer cancel()
			c.Request = c.Request.WithContext(ctx)
			policy := auth.DispatchPolicyStandard.WithModel("gpt-6-astra").WithSIWCIdentity(ctx, "causality-owner", "root", "")
			selected := e.store.TakePreferredAccountWithDispatch(a.ID(), 101, nil, nil, policy)
			require.Same(t, a, selected)
			// This case borrows capacity for a session already bound to A.
			e.store.BindSessionAffinity("root", a, "")
			// Both slots are taken AFTER the parent selection passed its capacity check.
			for i := 0; i < 2; i++ {
				lease, err := e.store.AcquireSIWCAgent(auth.WithSIWCImmediateAdmission(ctx), a, "causality-owner", "root", "", "gpt-6-astra")
				require.NoError(t, err)
				defer lease.Close()
			}
			url, guard := "", auth.SessionAffinityGuard{}
			body := []byte(siwcTestBody("", "preserve current input"))
			finish, err := h.prepareSIWCCapacityAdmission(c, &selected, &url, &guard, "root", body, "gpt-6-astra", 101, nil, func(candidate *auth.Account) bool { return !blocked || candidate.ID() != other.ID() }, policy)
			defer finish()
			if blocked {
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.Empty(t, mock.snapshot(), "filter must not be bypassed")
			} else {
				require.NoError(t, err)
				require.Same(t, other, selected)
				require.Equal(t, a.ID(), guard.PreservedAccountID())
				lease := auth.SIWCAgentFromContext(c.Request.Context())
				require.NotNil(t, lease)
				rows, _ := other.SIWCAgentSnapshots()
				require.Equal(t, 1, rows[0].Inflight)
				resp, err := e.execute(c.Request.Context(), selected, body, url, "causality-owner", "root")
				causalityDrain(t, resp, err)
				e.store.Release(selected)
				rows, _ = other.SIWCAgentSnapshots()
				require.Zero(t, rows[0].Inflight)
				require.Equal(t, 1, rows[0].Requests5m, "executor must consume the prepared lease only once")
				d := snapshotUpstreamTrace(c.Request.Context()).Transport.CapacityAdmission
				require.NotNil(t, d)
				require.Equal(t, 2, d.Attempts)
				require.Equal(t, "acquired", d.Result)
				// Reusing the outer context after completion must acquire a fresh
				// lease; the already-consumed prepared lease cannot be reused.
				resp, err = e.execute(c.Request.Context(), selected, body, url, "causality-owner", "root")
				causalityDrain(t, resp, err)
				rows, _ = other.SIWCAgentSnapshots()
				require.Zero(t, rows[0].Inflight)
				require.Equal(t, 2, rows[0].Requests5m)
			}
			finish()
			require.Zero(t, a.GetActiveRequests())
			require.Zero(t, other.GetActiveRequests())
		})
	}
}

func TestSIWCCapacityRestartRetainsPortableInput(t *testing.T) {
	body := []byte(`{"model":"gpt-6-astra","previous_response_id":"missing-private-history","input":[{"type":"message","role":"user","content":"do not change me"},{"type":"function_call","name":"tool","call_id":"c","arguments":"{}"},{"type":"function_call_output","call_id":"c","output":"keep result"},{"type":"compaction","encrypted_content":"old-registration"}]}`)
	ctx := auth.WithSIWCCapacitySpillover(t.Context())
	_, _, _, _, _, err := siwcExpandHistory(ctx, t.Name(), body, 1, "new")
	require.Error(t, err, "ordinary cache misses retain existing behavior without migration")
	ctx = context.WithValue(ctx, siwcLossyContinuationKey{}, true)
	out, _, restored, changed, dropped, err := siwcExpandHistory(ctx, t.Name(), body, 1, "new")
	require.NoError(t, err)
	require.False(t, restored)
	require.True(t, changed)
	require.Equal(t, 1, dropped)
	require.False(t, gjson.GetBytes(out, "previous_response_id").Exists())
	require.Equal(t, "do not change me", gjson.GetBytes(out, "input.0.content").String())
	require.Equal(t, "keep result", gjson.GetBytes(out, "input.2.output").String())
	require.EqualValues(t, 3, gjson.GetBytes(out, "input.#").Int())
	require.NotContains(t, string(out), "unavailable encrypted history has been omitted")
}

func TestSIWCCapacityPreselectedContinuationCanRestart(t *testing.T) {
	e, a, mock, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	c := selectedAdmissionContext(t, e, "root", "leaf")
	c.Request = c.Request.WithContext(auth.WithSIWCCapacitySpillover(c.Request.Context()))
	policy := auth.DispatchPolicyStandard.WithModel("gpt-6-astra").WithSIWCIdentity(c.Request.Context(), "causality-owner", "root", "missing-response")
	selected := e.store.NextExcludingWithDispatch(101, nil, nil, policy)
	require.Same(t, a, selected)
	defer e.store.Release(selected)
	// The selector already moved away from the previous owner. There is no
	// response history and no local prior-agent binding on this destination.
	guard, url := auth.PreserveSessionAffinity(a.ID()+100), ""
	body := []byte(siwcTestBody("missing-response", "keep this current input"))
	finish, err := h.prepareSIWCCapacityAdmission(c, &selected, &url, &guard, "root", body, "gpt-6-astra", 101, nil, nil, policy)
	require.NoError(t, err)
	defer finish()
	require.True(t, siwcMayRestartHistory(c.Request.Context()))
	resp, err := e.execute(c.Request.Context(), selected, body, url, "causality-owner", "root")
	causalityDrain(t, resp, err)
	calls := mock.snapshot()
	require.Len(t, calls, 1)
	require.False(t, gjson.GetBytes(calls[0].Body, "previous_response_id").Exists())
	require.Contains(t, string(calls[0].Body), "keep this current input")
}

// 50 arrivals/s, one hot root whose preferred registration stays full for the
// entire run. Real local HTTP/WS transport, synthetic upstream; no credentials
// or production traffic. Set CODEX_SPILLOVER_LOAD=1 for a full minute (3000).
func TestSIWCCapacitySpillover3000RPM(t *testing.T) {
	slots := 4
	if requested, err := strconv.Atoi(os.Getenv("CODEX_SPILLOVER_SLOTS")); err == nil && requested > 0 && requested <= 32 {
		slots = requested
	}
	e, a, mock, db := siwcMultiRuntime(t, slots)
	// The fake upstream normally records every body for assertions. Retaining
	// 3000 MiB of test evidence would obscure gateway GC/heap measurements.
	mock.recordLimit = 2
	cacheConfig := defaultResponseCacheConfig()
	cacheConfig.maxBytes, cacheConfig.maxEntries = 32<<20, 64
	resetResponseCacheStateForTest(cacheConfig)
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	h := NewHandler(e.store, db, nil, nil)
	ctx := auth.WithSIWCCapacitySpillover(t.Context())
	for i := 0; i < slots; i++ {
		lease, err := e.store.AcquireSIWCAgent(auth.WithSIWCImmediateAdmission(t.Context()), a, "causality-owner", "hot-root", "", "gpt-6-astra")
		require.NoError(t, err)
		defer lease.Close()
	}
	policy := auth.DispatchPolicyStandard.WithModel("gpt-6-astra").WithSIWCIdentity(ctx, "causality-owner", "hot-root", "")
	count := 250
	if os.Getenv("CODEX_SPILLOVER_LOAD") == "1" {
		count = 3000
	}
	results := make(chan error, count)
	payload := "mock throughput test"
	if size, err := strconv.Atoi(os.Getenv("CODEX_SPILLOVER_PAYLOAD_BYTES")); err == nil && size > 0 && size <= 4<<20 {
		payload = strings.Repeat("x", size)
	}
	body := []byte(siwcTestBody("", payload))
	latencies := make(chan time.Duration, count)
	successLatencies := make(chan time.Duration, count)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	cpuBefore := responseCacheBenchmarkCPU()
	var wg sync.WaitGroup
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	started := time.Now()
	for i := 0; i < count; i++ {
		<-ticker.C
		c := selectedAdmissionContext(t, e, "hot-root", fmt.Sprintf("leaf-%d", i))
		c.Request = c.Request.WithContext(auth.WithSIWCCapacitySpillover(c.Request.Context()))
		arrived := time.Now()
		wg.Add(1)
		go func() {
			defer wg.Done()
			completed := false
			defer func() {
				d := time.Since(arrived)
				latencies <- d
				if completed {
					successLatencies <- d
				}
			}()
			selected := e.store.NextExcludingWithDispatch(101, nil, nil, policy)
			if selected == nil {
				results <- fmt.Errorf("no candidate")
				return
			}
			url, guard := "", auth.SessionAffinityGuard{}
			finish, err := h.prepareSIWCCapacityAdmission(c, &selected, &url, &guard, "root", body, "gpt-6-astra", 101, nil, nil, policy)
			defer finish()
			if err != nil {
				results <- err
				return
			}
			defer e.store.Release(selected)
			// Hold overlapping leases so this is not just sequential selection.
			time.Sleep(40 * time.Millisecond)
			resp, err := e.execute(c.Request.Context(), selected, body, url, "causality-owner", "hot-root")
			if err != nil {
				results <- err
				return
			}
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err == nil && !strings.Contains(string(data), "response.completed") {
				err = fmt.Errorf("incomplete stream")
			}
			completed = err == nil
			results <- err
		}()
	}
	wg.Wait()
	cpuAfter := responseCacheBenchmarkCPU()
	runtime.ReadMemStats(&after)
	close(latencies)
	close(successLatencies)
	durations := make([]time.Duration, 0, count)
	for d := range latencies {
		durations = append(durations, d)
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	successDurations := make([]time.Duration, 0, count)
	for d := range successLatencies {
		successDurations = append(successDurations, d)
	}
	sort.Slice(successDurations, func(i, j int) bool { return successDurations[i] < successDurations[j] })
	close(results)
	failures := 0
	for err := range results {
		if err != nil {
			failures++
			if failures < 5 {
				t.Log(err)
			}
		}
	}
	t.Logf("arrivals=%d rate=3000 RPM elapsed=%s failures=%d available_slots=%d gomaxprocs=%d", count, time.Since(started), failures, slots, runtime.GOMAXPROCS(0))
	t.Logf("payload_bytes=%d cpu_seconds=%.4f allocated_mib=%.2f gc_cycles=%d latency_p50=%s latency_p95=%s latency_p99=%s", len(body), float64(cpuAfter-cpuBefore)/1e9, float64(after.TotalAlloc-before.TotalAlloc)/(1<<20), after.NumGC-before.NumGC, durations[(count-1)*50/100], durations[(count-1)*95/100], durations[(count-1)*99/100])
	if n := len(successDurations); n > 0 {
		t.Logf("successful=%d success_latency_p50=%s success_latency_p95=%s success_latency_p99=%s", n, successDurations[(n-1)*50/100], successDurations[(n-1)*95/100], successDurations[(n-1)*99/100])
	}
	runtime.GC()
	var settled runtime.MemStats
	runtime.ReadMemStats(&settled)
	t.Logf("heap_before_mib=%.2f heap_after_mib=%.2f heap_after_gc_mib=%.2f ws_handshakes=%d upstream_responses=%d retained_mock_requests=%d", float64(before.HeapAlloc)/(1<<20), float64(after.HeapAlloc)/(1<<20), float64(settled.HeapAlloc)/(1<<20), mock.handshakes.Load(), mock.responses.Load(), len(mock.snapshot()))
	require.Zero(t, a.GetActiveRequests())
	rows, waiting := a.SIWCAgentSnapshots()
	require.Zero(t, waiting)
	require.Equal(t, slots, rows[0].Inflight, "only held preferred leases remain")
	require.Zero(t, rows[1].Inflight)
	require.EqualValues(t, count-failures, mock.responses.Load(), "exactly one upstream generation per completed request")
	require.Zero(t, failures)
}
