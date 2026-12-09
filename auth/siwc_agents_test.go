package auth

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func agentStoreFixture(t *testing.T, limits ...int) (*Store, *Account) {
	t.Helper()
	return agentStoreFixtureWithFirstUse(t, false, limits...)
}

func agentStoreFixtureWithFirstUse(t *testing.T, fresh bool, limits ...int) (*Store, *Account) {
	t.Helper()
	return agentStoreFixtureAtPath(t, filepath.Join(t.TempDir(), "agents.db"), fresh, limits...)
}

func agentStoreFixtureAtPath(t *testing.T, path string, fresh bool, limits ...int) (*Store, *Account) {
	t.Helper()
	db, err := database.New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	var accountID int64
	for i := range limits {
		id := fmt.Sprintf("agent-%d", i)
		v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_" + id, Subject: "same-subject", Email: "same@example.test", AccessToken: "at-" + id, RefreshToken: "rt-" + id, ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
		fields, err := SIWCCredentialFields(v)
		require.NoError(t, err)
		_, accountID, _, err = db.SaveNewSIWCAuthorization(context.Background(), &database.SIWCRecord{ID: id, ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}, accountID)
		require.NoError(t, err)
		require.NoError(t, db.UpdateSIWCAgent(context.Background(), accountID, id, database.SIWCAgentSettings{Enabled: true}))
		if !fresh {
			_, err = db.SaveSIWCAgentWarmup(t.Context(), accountID, id, database.SIWCAgentWarmupState{FirstUsedAtMS: time.Now().Add(-time.Hour).UnixMilli()})
			require.NoError(t, err)
		}
	}
	s := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: limits[0]})
	t.Cleanup(s.Stop)
	require.NoError(t, s.LoadAccountByID(context.Background(), accountID))
	return s, s.FindByID(accountID)
}

func TestSIWCFirstContentAfterPhaseChange(t *testing.T) {
	request := &SIWCAgentRequest{Phase: "websocket"}
	lease := &SIWCAgentLease{
		pool: &siwcAgentPool{}, number: 1, started: time.Now(),
		agent: &siwcAgent{requests: map[uint64]*SIWCAgentRequest{1: request}},
	}
	lease.FirstContent()
	require.True(t, lease.streaming.Load())
	lease.agent.lastFirstMS = 73
	var readers sync.WaitGroup
	for range 16 {
		readers.Go(lease.FirstContent)
	}
	readers.Wait()
	require.EqualValues(t, 73, lease.agent.lastFirstMS)
	lease.Phase("http")
	require.False(t, lease.streaming.Load())
	lease.FirstContent()
	require.Equal(t, "streaming", request.Phase)
	require.True(t, lease.streaming.Load())
}

func closeSIWCLeases(leases []*SIWCAgentLease) {
	for _, l := range leases {
		l.Close()
	}
}

// fillSIWCAccount acquires count leases on the parent account's shared budget.
func fillSIWCAccount(t *testing.T, s *Store, a *Account, count int) []*SIWCAgentLease {
	t.Helper()
	ctx := WithSIWCImmediateAdmission(t.Context())
	leases := make([]*SIWCAgentLease, 0, count)
	for i := 0; i < count; i++ {
		l, err := s.AcquireSIWCAgent(ctx, a, "owner", fmt.Sprintf("fill-%d", i), "", "model")
		require.NoError(t, err)
		leases = append(leases, l)
	}
	return leases
}

// capAgentAtWarmupLimit puts one child into recovery warmup (per-agent cap 3)
// so a bound child can be full while siblings remain free under an account-level budget.
func capAgentAtWarmupLimit(a *Account, id string) {
	p := a.siwcPool()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, child := range p.agents {
		if child.id == id {
			child.warmupPending = true
			child.warmupUntil = time.Time{}
		}
	}
}

func TestSIWCAgentConcurrentCapacityAndCancellation(t *testing.T) {
	s, a := agentStoreFixture(t, 2, 2, 2)
	var wg sync.WaitGroup
	for i := 0; i < 120; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			lease, err := s.AcquireSIWCAgent(ctx, a, "owner", fmt.Sprint(i), "", "gpt-6-astra")
			if err != nil {
				t.Error(err)
				return
			}
			p := a.siwcPool()
			p.mu.Lock()
			if p.total > 18 {
				t.Errorf("parent overbooked: %d", p.total)
			}
			for _, child := range p.agents {
				if child.inflight > 18 {
					t.Errorf("agent overbooked: %s", child.id)
				}
			}
			p.mu.Unlock()
			if i%2 == 0 {
				cancel()
			}
			lease.Close()
			lease.Close()
		}(i)
	}
	wg.Wait()
	rows, waiting := a.SIWCAgentSnapshots()
	require.Zero(t, waiting)
	total := 0
	for _, r := range rows {
		require.Zero(t, r.Inflight)
		total += r.Requests5m
	}
	require.Equal(t, 120, total)
}

func TestSIWCAgentParentDisableWakesQueuedRequestsWithoutStoppingActiveLease(t *testing.T) {
	s, a := agentStoreFixture(t, 1, 1)
	capAgentAtWarmupLimit(a, "agent-0")
	ctx := WithSIWCRegistration(context.Background(), "agent-0")
	active, err := s.AcquireSIWCAgent(ctx, a, "owner", "active", "", "model")
	require.NoError(t, err)
	defer active.Close()
	extra := make([]*SIWCAgentLease, 0, 2)
	for i := 0; i < 2; i++ {
		l, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(ctx), a, "owner", "active", "", "model")
		require.NoError(t, err)
		extra = append(extra, l)
	}
	defer closeSIWCLeases(extra)
	queued, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		lease, err := s.AcquireSIWCAgent(queued, a, "owner", "queued", "", "model")
		if lease != nil {
			lease.Close()
		}
		result <- err
	}()
	require.Eventually(t, func() bool { _, waiting := a.SIWCAgentSnapshots(); return waiting == 1 }, time.Second, time.Millisecond)
	require.True(t, s.ApplyAccountEnabled(a.ID(), false))
	select {
	case err := <-result:
		require.ErrorContains(t, err, "parent account is disabled")
	case <-time.After(time.Second):
		t.Fatal("disabling the parent did not wake its queued child request")
	}
	rows, waiting := a.SIWCAgentSnapshots()
	require.Zero(t, waiting)
	require.Equal(t, 3, rows[0].Inflight, "disable must let existing streams finish")
	require.True(t, rows[0].Enabled, "parent gate must preserve child preferences")
	_, err = s.AcquireSIWCAgent(WithSIWCRegistration(context.Background(), "agent-1"), a, "", "", "", "model")
	require.ErrorContains(t, err, "parent account is disabled")
	require.True(t, s.ApplyAccountEnabled(a.ID(), true))
	lease, err := s.AcquireSIWCAgent(WithSIWCRegistration(context.Background(), "agent-1"), a, "", "", "", "model")
	require.NoError(t, err)
	lease.Close()
}

func TestSIWCManualTestKeepsDisabledStateScopeAndCapacity(t *testing.T) {
	s, a := agentStoreFixture(t, 1)
	base := WithSIWCRegistration(context.Background(), "agent-0")
	require.NoError(t, s.db.PatchSIWCAgent(base, a.ID(), "agent-0", map[string]interface{}{"enabled": false, "allowed_models": []string{"model"}}))
	require.NoError(t, s.ReloadSIWCAccount(base, a.ID()))
	require.True(t, s.ApplyAccountEnabled(a.ID(), false))
	require.False(t, a.SIWCModelConfigured("model"))
	require.True(t, a.SIWCTestModelConfigured("model"))
	manual := WithSIWCManualTest(base)
	lease, err := s.AcquireSIWCAgent(manual, a, "admin", "", "", "model")
	require.NoError(t, err)
	extra := make([]*SIWCAgentLease, 0, 8)
	for i := 0; i < 8; i++ {
		l, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(manual), a, "admin", "", "", "model")
		require.NoError(t, err)
		extra = append(extra, l)
	}
	defer func() {
		lease.Close()
		closeSIWCLeases(extra)
	}()
	limited, cancel := context.WithTimeout(manual, 30*time.Millisecond)
	defer cancel()
	_, err = s.AcquireSIWCAgent(limited, a, "admin", "", "", "model")
	require.ErrorIs(t, err, context.DeadlineExceeded, "tests must still reserve normal capacity")
	_, err = s.AcquireSIWCAgent(manual, a, "admin", "", "", "other-model")
	require.ErrorContains(t, err, "no available SIWC agent")
	_, err = s.AcquireSIWCAgent(base, a, "public", "", "", "model")
	require.ErrorContains(t, err, "parent account is disabled")
	lease.Close()
	closeSIWCLeases(extra)
	extra = nil
	rows, waiting := a.SIWCAgentSnapshots()
	require.Zero(t, waiting)
	require.False(t, rows[0].Enabled)
	require.Zero(t, rows[0].Inflight)
	s.ApplyAccountEnabled(a.ID(), true)
	_, err = s.AcquireSIWCAgent(base, a, "public", "", "", "model")
	require.ErrorContains(t, err, "no available SIWC agent", "a manual test must not enable the child")
	p := a.siwcPool()
	p.mu.Lock()
	p.agents[0].credential.ReauthorizationRequired = true
	p.mu.Unlock()
	_, err = s.AcquireSIWCAgent(manual, a, "admin", "", "", "model")
	require.ErrorContains(t, err, "no available SIWC agent", "manual tests cannot bypass a revoked grant")
}

func TestSIWCAgentStickyReloadFailureAndIndex(t *testing.T) {
	s, a := agentStoreFixture(t, 1, 1)
	first, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "session", "", "model")
	require.NoError(t, err)
	require.Equal(t, "agent-0", first.RegistrationID)
	second, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "other", "", "model")
	require.NoError(t, err)
	require.Equal(t, "agent-1", second.RegistrationID)
	rest := fillSIWCAccount(t, s, a, int(a.GetSIWCDefaultConcurrencyLimit())-2)
	_, _, _, _, available := a.fastSchedulerSnapshot(int64(s.GetMaxConcurrency()), time.Now())
	require.False(t, available, "full account budget must leave indexed candidates")
	require.NoError(t, s.ReloadSIWCAccount(context.Background(), a.ID()))
	first.Close()
	second.Close()
	closeSIWCLeases(rest)
	sticky, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "session", "", "model")
	require.NoError(t, err)
	require.Equal(t, first.RegistrationID, sticky.RegistrationID)
	require.Equal(t, "sticky_session", sticky.Reason)
	sticky.Completed("owner", "resp-sticky")
	sticky.Close()
	next, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "changed-session", "resp-sticky", "model")
	require.NoError(t, err)
	require.Equal(t, first.RegistrationID, next.RegistrationID)
	require.True(t, next.CredentialFailure("invalid_grant", 401))
	next.Close()
	require.NoError(t, s.ReloadSIWCAccount(context.Background(), a.ID()), "unchanged DB revision must not revive a rejected grant")
	require.True(t, a.SIWCSupportsModel("model"))
	require.Equal(t, StatusReady, a.Status)
	recovered, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "session", "resp-sticky", "model")
	require.NoError(t, err)
	defer recovered.Close()
	require.Equal(t, "agent-1", recovered.RegistrationID)
	require.True(t, recovered.Changed)
}

func TestSIWCAgentModelCatalogAndRefreshIsolation(t *testing.T) {
	s, a := agentStoreFixture(t, 2, 2)
	agents, err := s.db.ListSIWCAgents(context.Background(), a.ID())
	require.NoError(t, err)
	agents[0].Settings.Catalog = []string{"model-a"}
	agents[0].Settings.CatalogAt = time.Now().Format(time.RFC3339)
	agents[1].Settings.Catalog = []string{"model-b"}
	agents[1].Settings.CatalogAt = time.Now().Format(time.RFC3339)
	for _, child := range agents {
		require.NoError(t, s.db.UpdateSIWCAgent(context.Background(), a.ID(), child.Record.ID, child.Settings))
	}
	require.NoError(t, s.ReloadSIWCAccount(context.Background(), a.ID()))
	l, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "session", "", "model-b")
	require.NoError(t, err)
	defer l.Close()
	require.Equal(t, "agent-1", l.RegistrationID)
	v, _, err := s.SIWCAccountCredentialsAfterRejection(WithSIWCAgentLease(context.Background(), l), a, "")
	require.NoError(t, err)
	require.Equal(t, "at-agent-1", v.AccessToken)
	require.Equal(t, "agent-0", a.SIWCRegistrationID)
	require.Equal(t, "at-agent-0", a.SIWCAccessToken)
	require.False(t, a.SIWCSupportsModel("other-model"))
}

func TestSIWCCreditsBypassOnlyLocalSnapshots(t *testing.T) {
	for _, balance := range []string{"unknown", "zero", "overage"} {
		t.Run(balance, func(t *testing.T) {
			a := plus5hExhausted()
			a.UpstreamType = UpstreamSIWC
			a.SIWCEnabled = true
			a.SIWCGranted = true
			a.SIWCRegistrationID = "reg"
			a.SIWCAccessToken = "at"
			a.CreditEnabled = true
			a.CreditSkipUsageWindow = true
			a.UsagePercent7dValid = true
			a.UsagePercent7d = 100
			a.Reset7dAt = time.Now().Add(time.Hour)
			a.effectiveAutoPause5h = 0.9
			a.effectiveAutoPause7d = 0.9
			a.CreditsValid = balance != "unknown"
			a.CreditsOverageLimitReached = balance == "overage"
			require.True(t, a.IsAvailable())
			require.False(t, a.quotaAutoPausedLocked(time.Now()))
			require.EqualValues(t, 20, a.quotaAutoPause5hGuardConcurrencyLimitLocked(20, time.Now()))
			_, _, _, _, available := a.fastSchedulerSnapshot(20, time.Now())
			require.True(t, available)
			a.SetCooldownUntil(time.Now().Add(time.Minute), "siwc_usage_limit")
			require.False(t, a.IsAvailable())
			a.Status = StatusReady
			a.SIWCEnabled = false
			require.False(t, a.creditSkipsUsageWindowLocked(), "native/BPS must still require a real credit sample")
		})
	}
}

func TestSIWCAgentRefreshAllIsolatesRevokedGrant(t *testing.T) {
	s, a := agentStoreFixture(t, 2, 2)
	s.siwcClientFactory = func(string) (*SIWCClient, error) {
		return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
			require.NoError(t, r.ParseForm())
			if r.Form.Get("client_id") == "oaiapp_agent-0" {
				return siwcTestResponse(400, map[string]interface{}{"error": "invalid_grant"}), nil
			}
			require.Equal(t, "oaiapp_agent-1", r.Form.Get("client_id"))
			require.Equal(t, "rt-agent-1", r.Form.Get("refresh_token"))
			return siwcTestResponse(200, map[string]interface{}{"access_token": "new-child-1", "refresh_token": "new-rt-child-1", "expires_in": 3600, "token_type": "Bearer"}), nil
		})}}, nil
	}
	require.Error(t, s.RefreshAccountCredential(context.Background(), a.ID(), "siwc"))
	r, err := s.db.GetSIWCRecord(context.Background(), "agent-1")
	require.NoError(t, err)
	require.Equal(t, "new-child-1", r.Credentials["access_token"])
	require.True(t, a.SIWCSupportsModel("model"))
	require.NoError(t, s.ReloadSIWCAccount(context.Background(), a.ID()))
	l, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "", "", "model")
	require.NoError(t, err)
	defer l.Close()
	require.Equal(t, "agent-1", l.RegistrationID)
}
