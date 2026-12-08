package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Exercise public ingress and return the ID that the client actually received.
func affinityGuardTurn(ctx context.Context, server *httptest.Server, ingress, root, previous string) (string, error) {
	body := map[string]any{"model": "gpt-6-astra", "input": "continue the task", "previous_response_id": previous}
	if ingress == "downstream_ws" {
		headers := http.Header{"Session-Id": []string{root}}
		conn, _, err := websocket.DefaultDialer.DialContext(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", headers)
		if err != nil {
			return "", err
		}
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		if err := conn.SetReadDeadline(deadline); err != nil {
			return "", err
		}
		body["type"] = "response.create"
		if err := conn.WriteJSON(body); err != nil {
			return "", err
		}
		for {
			_, event, err := conn.ReadMessage()
			if err != nil {
				return "", err
			}
			switch gjson.GetBytes(event, "type").String() {
			case "response.completed":
				return gjson.GetBytes(event, "response.id").String(), nil
			case "error", "response.failed":
				return "", fmt.Errorf("downstream WebSocket: %s", event)
			}
		}
	}

	path := "/v1/responses"
	if ingress == "compact" {
		path += "/compact"
	}
	body["stream"] = ingress == "buffered_retry"
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+path, strings.NewReader(string(raw)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Session-Id", root)
	req.Header.Set("Content-Type", "application/json")
	resp, err := server.Client().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s %d: %s", path, resp.StatusCode, data)
	}
	if ingress != "buffered_retry" {
		return responseIDFromPayload(data), nil
	}
	var id string
	err = ReadSSEStreamWithEvent(strings.NewReader(string(data)), func(_ string, event []byte) bool {
		if gjson.GetBytes(event, "type").String() == "response.completed" {
			id = responseIDFromPayload(event)
		}
		return true
	})
	if err == nil && id == "" {
		err = fmt.Errorf("buffered response did not complete: %s", data)
	}
	return id, err
}

func TestSessionAffinityGuardAcrossHandlerContinuations(t *testing.T) {
	for _, ingress := range []string{"responses_http", "downstream_ws", "compact", "buffered_retry"} {
		t.Run(ingress, func(t *testing.T) {
			e, a, mock, db := siwcMultiRuntime(t, 1)
			b := spilloverOtherAccount(t, e, db)
			store := e.store
			h := NewHandler(store, db, nil, nil)
			h.siwcOnce.Do(func() { h.siwcRuntime = e })
			e.compactionCodec = db
			a.SIWCTransport, b.SIWCTransport = "http", "http"
			if ingress == "buffered_retry" {
				// Failing the WS handshake leaves the request payload unsent and
				// exercises the handler's buffered sticky transport retry.
				b.SIWCTransport = "ws"
			}
			store.SetAffinityMode(auth.AffinityModeStrict)
			store.SetSessionSlotBuffer(time.Minute)
			store.SetSessionSlotBufferEnabled(true)
			store.SetRetryIntervalMS(0)
			store.SetMaxRetries(1)
			store.SetTransportRetryPolicy(transportRetryPolicySticky)
			require.True(t, store.ApplyAccountSessionCapacity(a.ID(), true, 2, 300))
			require.True(t, store.ApplyAccountSessionCapacity(b.ID(), true, 2, 300))
			old := CurrentRuntimeSettings()
			t.Cleanup(func() { ApplyRuntimeSettings(old) })
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
				s.CodexForkAccountFallbackEnabled = true
				s.ContinuousRetryPolicy = database.ContinuousRetryPolicy{Enabled: ingress == "buffered_retry", StatusCodes: []int{504}}
				return s
			})

			keyID, err := db.InsertAPIKey(t.Context(), "affinity-guard-test", "sk-affinity-guard-test")
			require.NoError(t, err)
			root, owner := NewUpstreamSessionUUID(), responseCacheOwner(keyID)
			key := sessionAffinityKey(root, keyID)
			store.BindSessionAffinity(key, a, "")
			_, err = db.CommitSessionContinuity(t.Context(), hashRiskIdentity(key), database.SessionContinuityRecord{
				AccountID: a.ID(), UpstreamMode: "siwc", LastSeen: time.Now(),
			})
			require.NoError(t, err)
			previous := "resp_previous_" + root
			require.Equal(t, "saved", setSIWCHistory(t.Context(), siwcHistoryOwner(owner), previous, []json.RawMessage{
				json.RawMessage(fmt.Sprintf(`{"type":%q,"account_id":%d,"credential_owner":"previous","items":1}`, siwcHistoryMetadataType, a.ID())),
				json.RawMessage(`{"role":"assistant","content":"previous answer"}`),
			}).Result)
			h.recordResponseAccountAffinity(owner, previous, a.ID(), key, "gpt-6-astra", auth.UpstreamSIWC)
			var holders []*auth.SIWCAgentLease
			for _, registration := range []string{"agent-0", "agent-1"} {
				ctx := auth.WithSIWCImmediateAdmission(auth.WithSIWCRegistration(t.Context(), registration))
				held, err := store.AcquireSIWCAgent(ctx, a, owner, root, "", "gpt-6-astra")
				require.NoError(t, err)
				t.Cleanup(held.Close)
				holders = append(holders, held)
			}

			var attempts atomic.Int32
			arrived, finish := make(chan struct{}), make(chan struct{})
			var arrivedOnce, finishOnce sync.Once
			finishBorrower := func() { finishOnce.Do(func() { close(finish) }) }
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") == "Bearer mock-at" {
					n := attempts.Add(1)
					if ingress == "buffered_retry" && n == 1 {
						conn, _, err := w.(http.Hijacker).Hijack()
						if err == nil {
							_ = conn.Close()
						}
						return
					}
					arrivedOnce.Do(func() { close(arrived) })
					select {
					case <-finish:
					case <-r.Context().Done():
						return
					}
				}
				mock.ServeHTTP(w, r)
			}))
			defer upstream.Close()
			e.endpoint = upstream.URL
			mock.output = json.RawMessage(siwcTestCompactOutput)

			router := gin.New()
			router.Use(func(c *gin.Context) {
				c.Set(contextAPIKeyID, keyID)
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: keyID})
				attachUpstreamTrace(c, store)
			})
			wsDone := make(chan struct{})
			router.GET("/v1/responses", func(c *gin.Context) { defer close(wsDone); h.ResponsesWebSocket(c) })
			router.POST("/v1/responses", h.Responses)
			router.POST("/v1/responses/compact", h.ResponsesCompact)
			server := httptest.NewServer(router)
			defer server.Close()
			defer finishBorrower()
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			type result struct {
				id  string
				err error
			}
			completed := make(chan result, 1)
			go func() {
				id, err := affinityGuardTurn(ctx, server, ingress, root, previous)
				completed <- result{id, err}
			}()
			select {
			case <-arrived:
			case out := <-completed:
				t.Fatalf("turn did not reach the borrower: response %q, error %v", out.id, out.err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			durableOwner := func() {
				id, ok := store.SessionAffinityAccountID(key)
				require.True(t, ok)
				require.Equal(t, a.ID(), id)
				id, ok = store.AccountSessionAccountID(key, time.Now())
				require.True(t, ok)
				require.Equal(t, a.ID(), id)
				require.Zero(t, store.AccountSessionCount(b.ID(), time.Now()))
			}
			durableOwner()
			require.EqualValues(t, 1, b.GetActiveRequests())
			for _, held := range holders {
				held.Close()
			}
			// Turn N+1 completes on A while turn N is still executing on B.
			next, err := affinityGuardTurn(ctx, server, "responses_http", root, previous)
			require.NoError(t, err)
			require.NotEmpty(t, next)
			mapped, ok := lookupResponseAccountAffinity(ctx, nil, owner, next)
			require.True(t, ok)
			require.Equal(t, a.ID(), mapped.AccountID)
			finishBorrower()
			out := <-completed
			require.NoError(t, out.err)
			require.NotEmpty(t, out.id)
			if ingress == "downstream_ws" {
				select {
				case <-wsDone:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			mapped, ok = lookupResponseAccountAffinity(ctx, nil, owner, out.id)
			require.True(t, ok)
			require.Equal(t, b.ID(), mapped.AccountID)
			if ingress == "compact" {
				foundPriorTranscript := false
				for _, seen := range mock.snapshot() {
					if strings.Contains(string(seen.Body), "previous answer") {
						foundPriorTranscript = true
						break
					}
				}
				require.True(t, foundPriorTranscript, "SIWC compact must expand previous_response_id history rather than compacting only the new delta")
			}
			capacity := b.SIWCQueueCapacitySnapshot(ctx, owner, "", out.id, "gpt-6-astra")
			require.NotNil(t, capacity.BoundAgent)
			require.Equal(t, "overflow", capacity.BoundAgent.RegistrationID)
			require.Zero(t, capacity.Inflight)
			require.Zero(t, b.GetOccupiedRequests())
			durableOwner()
			final, err := affinityGuardTurn(ctx, server, "responses_http", root, out.id)
			require.NoError(t, err)
			mapped, ok = lookupResponseAccountAffinity(ctx, nil, owner, final)
			require.True(t, ok)
			require.Equal(t, a.ID(), mapped.AccountID)
			record, found, err := db.ReadSessionContinuity(ctx, hashRiskIdentity(key))
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, a.ID(), record.AccountID)
			wantAttempts := 1
			if ingress == "buffered_retry" {
				wantAttempts = 2
			}
			require.EqualValues(t, wantAttempts, attempts.Load())
			db.FlushUsageLogs()
			logs, err := db.ListRecentUsageLogs(ctx, 10)
			require.NoError(t, err)
			var diagnostics []byte
			for _, log := range logs {
				if log.AccountID == b.ID() && log.StatusCode == 200 {
					detail, err := db.GetUsageRequestDiagnostics(ctx, log.ID)
					require.NoError(t, err)
					diagnostics = detail.Diagnostics
					break
				}
			}
			require.NotEmpty(t, diagnostics)
			for key, id := range map[string]int64{"root_account_id": a.ID(), "observed_root_account_id": a.ID(), "initial_selected_account_id": b.ID(), "admitted_account_id": b.ID(), "preserved_session_account_id": a.ID(), "selected_account_id": b.ID()} {
				require.Equal(t, id, gjson.GetBytes(diagnostics, key).Int(), key)
			}
			require.Equal(t, "temporary_capacity_overflow", gjson.GetBytes(diagnostics, "selection").String())
		})
	}
}

func TestSessionAffinityGuardLiveOnlyPreviousResponse(t *testing.T) {
	e, a, mock, db := siwcMultiRuntime(t, 1)
	b := spilloverOtherAccount(t, e, db)
	h := NewHandler(e.store, db, nil, nil)
	a.SIWCTransport, b.SIWCTransport = "ws", "http"
	owner, root := "causality-owner", "root"
	id := siwcTestCall(t, e, a, owner, siwcTestBody("", "original conversation"))
	history := getSIWCHistory(t.Context(), owner, id)
	require.Equal(t, responseCacheLookupHit, history.Kind)
	require.Greater(t, len(history.Items), 1)
	fullInput := append([]json.RawMessage{}, history.Items[1:]...)
	fullInput = append(fullInput, json.RawMessage(`{"role":"user","content":"next turn"}`))
	inputBody := func(input any) []byte {
		body, err := json.Marshal(map[string]any{"model": "gpt-6-astra", "previous_response_id": id, "input": input})
		require.NoError(t, err)
		return body
	}
	respCache.mu.Lock()
	respCache.removeEntryLocked(respCache.store[responseCacheStoreKey(siwcHistoryOwner(owner), id)], responseCacheRemovalByteEviction)
	respCache.mu.Unlock()
	run := func(selected *auth.Account, body []byte, prior int64) (bool, error) {
		c := selectedAdmissionContext(t, e, root, "leaf")
		ctx := auth.WithSIWCCapacitySpillover(c.Request.Context())
		c.Request = c.Request.WithContext(ctx)
		policy := auth.DispatchPolicyStandard.WithModel("gpt-6-astra").WithSIWCIdentity(ctx, owner, root, id)
		selected = e.store.TakePreferredAccountWithDispatch(selected.ID(), 0, nil, nil, policy)
		require.NotNil(t, selected)
		guard, proxyURL := auth.PreserveSessionAffinity(a.ID()), ""
		release, err := h.prepareSIWCCapacityAdmission(c, &selected, &proxyURL, &guard, root, body, "gpt-6-astra", 0, nil, nil, policy, prior)
		defer release()
		if err == nil {
			defer h.releaseResponseAccountSlot(c, selected, root, guard)
		}
		return siwcMayRestartHistory(c.Request.Context()), err
	}
	restart, err := run(b, inputBody("next delta"), a.ID())
	var failure *Error
	require.True(t, errors.As(err, &failure))
	require.Equal(t, "siwc_response_context_unavailable", failure.Code)
	require.False(t, restart)
	restart, err = run(b, inputBody([]json.RawMessage{json.RawMessage(`{"role":"assistant","content":"partial previous answer"}`)}), a.ID())
	require.ErrorAs(t, err, &failure)
	require.Equal(t, "siwc_response_context_unavailable", failure.Code)
	require.False(t, restart)
	require.Zero(t, b.GetOccupiedRequests())
	restart, err = run(a, inputBody("next delta"), a.ID())
	require.NoError(t, err)
	require.False(t, restart)
	restart, err = run(b, inputBody("next delta"), b.ID())
	require.NoError(t, err, "a guard for A cannot force a restart when B is the recorded producer")
	require.False(t, restart)
	restart, err = run(b, inputBody(fullInput), a.ID())
	require.NoError(t, err)
	require.True(t, restart, "a complete supplied transcript can restart on B")
	siwcTestCall(t, e, a, owner, siwcTestBody(id, "continue on the original socket"))
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, seen[0].Connection, seen[1].Connection)
	require.Equal(t, id, gjson.GetBytes(seen[1].Body, "previous_response_id").String())
}

func TestSessionAffinityGuardDiagnosticsOnAdmissionRace(t *testing.T) {
	e, a, _, db := siwcMultiRuntime(t, 1)
	b := spilloverOtherAccount(t, e, db)
	h := NewHandler(e.store, db, nil, nil)
	const root, owner, model = "root", "causality-owner", "gpt-6-astra"
	e.store.BindSessionAffinity(root, a, "")
	c := selectedAdmissionContext(t, e, root, "leaf")
	ctx := auth.WithSIWCCapacitySpillover(c.Request.Context())
	c.Request = c.Request.WithContext(ctx)
	state := usageRequestDiagnosticState(c)
	recordUsageRootAccount(c, a.ID(), true)
	policy := auth.DispatchPolicyStandard.WithModel(model).WithSIWCIdentity(ctx, owner, root, "")
	selected, proxyURL, guard := e.store.NextForContinuationWithDispatchGuard(root, 101, nil, nil, policy)
	require.Same(t, a, selected)
	require.False(t, guard.PreservesExisting())
	for _, registration := range []string{"agent-0", "agent-1"} {
		lease, err := e.store.AcquireSIWCAgent(auth.WithSIWCRegistration(ctx, registration), a, owner, root, "", model)
		require.NoError(t, err)
		defer lease.Close()
	}
	release, err := h.prepareSIWCCapacityAdmission(c, &selected, &proxyURL, &guard, root, []byte(siwcTestBody("", "new turn")), model, 101, nil, nil, policy)
	require.NoError(t, err)
	defer release()
	defer h.releaseResponseAccountSlot(c, selected, root, guard)
	require.Same(t, b, selected)
	require.Equal(t, a.ID(), state.ObservedRootAccountID)
	require.Equal(t, a.ID(), state.InitialAccountID)
	require.Equal(t, b.ID(), state.AdmittedAccountID)
	require.Equal(t, a.ID(), state.PreservedAccountID)
	d := snapshotUpstreamTrace(c.Request.Context()).Transport.CapacityAdmission
	require.NotNil(t, d)
	require.Equal(t, 2, d.Attempts)
	require.Equal(t, state.ObservedRootAccountID, d.ObservedRootAccountID)
	require.Equal(t, state.InitialAccountID, d.OriginalAccountID)
	require.Equal(t, state.AdmittedAccountID, d.SelectedAccountID)
	require.Equal(t, state.PreservedAccountID, d.PreservedAccountID)

	allocs := testing.AllocsPerRun(100, func() { recordUsageCapacityAdmission(c, a.ID(), a.ID(), 0) })
	require.Zero(t, allocs, "recording admission on the owner uses the existing diagnostics")
}

// Blocker regression: when borrower B produced previous_response_id on a live
// WS socket while A owns the durable session and cached transcript is evicted,
// a live-only delta continuation routes to B's live socket while preserving A.
func TestSessionAffinityGuardBorrowerProducedLiveOnlyContinuation(t *testing.T) {
	e, a, mock, db := siwcMultiRuntime(t, 1)
	b := spilloverOtherAccount(t, e, db)
	store := e.store
	h := NewHandler(store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	a.SIWCTransport, b.SIWCTransport = "ws", "ws"
	store.SetAffinityMode(auth.AffinityModeStrict)
	store.SetRetryIntervalMS(0)
	require.True(t, store.ApplyAccountSessionCapacity(a.ID(), true, 2, 300))
	require.True(t, store.ApplyAccountSessionCapacity(b.ID(), true, 2, 300))
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexForkAccountFallbackEnabled = true
		return s
	})

	keyID, err := db.InsertAPIKey(t.Context(), "live-producer-test", "sk-live-producer-test")
	require.NoError(t, err)
	root, owner := NewUpstreamSessionUUID(), responseCacheOwner(keyID)
	key := sessionAffinityKey(root, keyID)
	store.BindSessionAffinity(key, a, "")
	_, err = db.CommitSessionContinuity(t.Context(), hashRiskIdentity(key), database.SessionContinuityRecord{
		AccountID: a.ID(), UpstreamMode: "siwc", LastSeen: time.Now(),
	})
	require.NoError(t, err)

	// Hold A busy so turn 1 overflows to B and creates resp_B on B's WS socket.
	var holders []*auth.SIWCAgentLease
	for _, reg := range []string{"agent-0", "agent-1"} {
		held, err := store.AcquireSIWCAgent(auth.WithSIWCImmediateAdmission(auth.WithSIWCRegistration(t.Context(), reg)), a, owner, root, "", "gpt-6-astra")
		require.NoError(t, err)
		t.Cleanup(held.Close)
		holders = append(holders, held)
	}

	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(contextAPIKeyID, keyID)
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: keyID})
		attachUpstreamTrace(c, store)
	})
	router.POST("/v1/responses", h.Responses)
	server := httptest.NewServer(router)
	defer server.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	respB, err := affinityGuardTurn(ctx, server, "responses_http", root, "")
	require.NoError(t, err)
	require.NotEmpty(t, respB)
	mapped, ok := lookupResponseAccountAffinity(ctx, nil, owner, respB)
	require.True(t, ok)
	require.Equal(t, b.ID(), mapped.AccountID)

	// Release A so A is now completely free and still the durable session owner.
	for _, held := range holders {
		held.Close()
	}
	boundID, bound := store.SessionAffinityAccountID(key)
	require.True(t, bound)
	require.Equal(t, a.ID(), boundID)

	// Evict respB's cached transcript so only B's live WS socket holds the state.
	respCache.mu.Lock()
	if entry := respCache.store[responseCacheStoreKey(siwcHistoryOwner(owner), respB)]; entry != nil {
		respCache.removeEntryLocked(entry, responseCacheRemovalByteEviction)
	}
	respCache.mu.Unlock()

	// Next turn sends delta-only previous_response_id=respB. Must route to B's
	// live socket and succeed while keeping A as durable owner and B's window free.
	respNext, err := affinityGuardTurn(ctx, server, "responses_http", root, respB)
	require.NoError(t, err)
	require.NotEmpty(t, respNext)
	seen := mock.snapshot()
	require.GreaterOrEqual(t, len(seen), 2)
	require.Equal(t, seen[0].Connection, seen[1].Connection, "live-only delta turn must reuse borrower B's producing socket")
	require.Equal(t, respB, gjson.GetBytes(seen[1].Body, "previous_response_id").String(), "seen[0]=%s seen[1]=%s", string(seen[0].Body), string(seen[1].Body))
	boundID, bound = store.SessionAffinityAccountID(key)
	require.True(t, bound)
	require.Equal(t, a.ID(), boundID, "durable session owner must remain A")
	require.Zero(t, store.AccountSessionCount(b.ID(), time.Now()), "borrower B must not hold a durable session window")
	require.Zero(t, b.GetOccupiedRequests())
}

// Blocker regression: when a brand-new unbound session's initial child admission
// overflows from A to B, B must become the first durable owner and A must not
// keep a leaked account session window.
func TestFreshRootChildAdmissionOverflowBindsReplacementAndCleansInitialWindow(t *testing.T) {
	e, a, _, db := siwcMultiRuntime(t, 1)
	b := spilloverOtherAccount(t, e, db)
	store := e.store
	h := NewHandler(store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	a.SIWCTransport, b.SIWCTransport = "http", "http"
	require.True(t, store.ApplyAccountSessionCapacity(a.ID(), true, 1, 300))
	require.True(t, store.ApplyAccountSessionCapacity(b.ID(), true, 1, 300))

	const root, owner, model = "fresh-unbound-root", "causality-owner", "gpt-6-astra"
	key := sessionAffinityKey(root, 101)
	c := selectedAdmissionContext(t, e, root, "leaf")
	ctx := auth.WithSIWCCapacitySpillover(c.Request.Context())
	c.Request = c.Request.WithContext(ctx)
	policy := auth.DispatchPolicyStandard.WithModel(model).WithSIWCIdentity(ctx, owner, root, "")

	// Take A as initial fresh pick (opening A's hard session window).
	selected := store.TakePreferredAccountWithDispatch(a.ID(), 101, nil, nil, policy)
	require.Same(t, a, selected)
	require.True(t, store.AdmitAccountSession(selected, key, time.Now()))
	require.EqualValues(t, 1, store.AccountSessionCount(a.ID(), time.Now()))

	// Saturate all of A's SIWC children before child admission runs.
	for _, reg := range []string{"agent-0", "agent-1"} {
		held, err := store.AcquireSIWCAgent(auth.WithSIWCImmediateAdmission(auth.WithSIWCRegistration(ctx, reg)), a, owner, root, "", model)
		require.NoError(t, err)
		defer held.Close()
	}

	var guard auth.SessionAffinityGuard
	proxyURL := selected.GetProxyURL()
	release, err := h.prepareSIWCCapacityAdmission(c, &selected, &proxyURL, &guard, key, []byte(siwcTestBody("", "fresh turn")), model, 101, nil, nil, policy)
	require.NoError(t, err)
	defer release()
	require.Same(t, b, selected)
	require.False(t, guard.PreservesExisting(), "fresh unbound session must not fabricate a PreserveSessionAffinity guard for A")
	require.Zero(t, store.AccountSessionCount(a.ID(), time.Now()), "tentative initial account A must not leak its session window")
	require.EqualValues(t, 1, store.AccountSessionCount(b.ID(), time.Now()), "fresh replacement B must hold the admitted session window")

	// Binding with the returned guard must bind B as the first durable owner.
	store.BindSessionAffinityWithGuard(key, selected, proxyURL, guard)
	boundID, bound := store.SessionAffinityAccountID(key)
	require.True(t, bound)
	require.Equal(t, b.ID(), boundID)
	h.releaseResponseAccountSlot(c, selected, key, guard)
}
