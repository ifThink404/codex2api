package auth

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestCodexAccessDeniedRefreshHotGateNeedsNoDatabase(t *testing.T) {
	// No database connection exists: any accidental SQL access would fail/panic.
	s := &Store{db: &database.DB{}, accessDeniedRecovery: codexAccessDeniedRecovery{
		queue: make(chan int64, 1), next: map[int64]time.Time{1: time.Now().Add(time.Hour)},
	}}
	a := &Account{DBID: 1, AccessToken: "at", RefreshToken: "rt"}
	for i := 0; i < 1000; i++ {
		require.False(t, s.RequestCodexAccessDeniedRefresh(a))
	}
	require.Empty(t, s.accessDeniedRecovery.queue)
}

var accessDeniedGateBenchmarkResult bool

func BenchmarkCodexAccessDeniedWarmGate(b *testing.B) {
	s := &Store{db: &database.DB{}, accessDeniedRecovery: codexAccessDeniedRecovery{
		queue: make(chan int64, 1), next: map[int64]time.Time{1: time.Now().Add(time.Hour)},
	}}
	a := &Account{DBID: 1, AccessToken: "at", RefreshToken: "rt"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		accessDeniedGateBenchmarkResult = s.RequestCodexAccessDeniedRefresh(a)
	}
}

func TestCodexAccessDeniedRefreshSingleParentAcrossStores(t *testing.T) {
	var calls atomic.Int32
	s, db, _, a := codexRefreshRecoveryFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		require.NoError(t, r.ParseForm())
		require.Equal(t, "old-rt", r.Form.Get("refresh_token"))
		sendCodexRefreshSuccess(w)
	})
	v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_access_denied", Subject: "user", AccessToken: "child-at", RefreshToken: "child-rt", ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
	fields, err := SIWCCredentialFields(v)
	require.NoError(t, err)
	_, _, _, err = db.SaveNewSIWCAuthorization(t.Context(), &database.SIWCRecord{ID: "access-denied-child", ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}, a.ID())
	require.NoError(t, err)
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	second := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2})
	defer second.Stop()
	require.NoError(t, second.LoadAccountByID(t.Context(), a.ID()))
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				s.RequestCodexAccessDeniedRefresh(a)
			} else {
				second.RequestCodexAccessDeniedRefresh(second.FindByID(a.ID()))
			}
		}(i)
	}
	wg.Wait()
	require.Eventually(t, func() bool {
		row, err := db.GetAccountByID(t.Context(), a.ID())
		return err == nil && row.GetCredential("access_token") == "new-at"
	}, 5*time.Second, 10*time.Millisecond)
	require.EqualValues(t, 1, calls.Load())
	record, err := db.GetSIWCRecord(t.Context(), "access-denied-child")
	require.NoError(t, err)
	require.Equal(t, "child-rt", record.Credentials["refresh_token"])
	for i := 0; i < 20; i++ {
		require.False(t, s.RequestCodexAccessDeniedRefresh(a))
	}
	// Losing the memory hint (as on restart) cannot replenish the durable window.
	ok, next, err := db.ClaimCodexAccessDeniedRefresh(t.Context(), a.ID(), time.Now())
	require.NoError(t, err)
	require.False(t, ok)
	s.accessDeniedRecovery.mu.Lock()
	delete(s.accessDeniedRecovery.next, a.ID())
	s.accessDeniedRecovery.mu.Unlock()
	require.True(t, s.RequestCodexAccessDeniedRefresh(a))
	require.Eventually(t, func() bool {
		s.accessDeniedRecovery.mu.Lock()
		defer s.accessDeniedRecovery.mu.Unlock()
		return s.accessDeniedRecovery.next[a.ID()].Equal(next)
	}, time.Second, 10*time.Millisecond)
	require.EqualValues(t, 1, calls.Load())
}

func TestCodexAccessDeniedRefreshFailureHasOneRTAttempt(t *testing.T) {
	var calls atomic.Int32
	s, db, _, a := codexRefreshRecoveryFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		require.Equal(t, http.MethodPost, r.Method)
		require.NoError(t, r.ParseForm())
		require.Equal(t, "old-rt", r.Form.Get("refresh_token"))
		w.WriteHeader(503)
	})
	require.NoError(t, db.UpdateCredentials(t.Context(), a.ID(), map[string]interface{}{"session_token": "session-must-not-be-used"}))
	require.NoError(t, s.LoadAccountByID(t.Context(), a.ID()))
	a = s.FindByID(a.ID())
	a.mu.Lock()
	a.SessionToken = "session-must-not-be-used"
	a.mu.Unlock()
	require.True(t, s.RequestCodexAccessDeniedRefresh(a))
	require.Eventually(t, func() bool {
		retryAt, terminal, err := db.CredentialRefreshRetry(t.Context(), credentialRefreshScope("codex", "old-rt", "session-must-not-be-used"))
		return err == nil && !terminal && retryAt.After(time.Now())
	}, 5*time.Second, 10*time.Millisecond)
	require.EqualValues(t, 1, calls.Load(), "no ordinary inner retries or Session fallback")
	require.False(t, s.RequestCodexAccessDeniedRefresh(a))
	// Clearing temporary backoff cannot clear the separate hourly recovery rule.
	require.NoError(t, db.ClearCredentialRefreshRetry(t.Context(), credentialRefreshScope("codex", "old-rt", "session-must-not-be-used")))
	ok, _, err := db.ClaimCodexAccessDeniedRefresh(t.Context(), a.ID(), time.Now())
	require.NoError(t, err)
	require.False(t, ok)
	require.Equal(t, "old-at", a.GetAccessToken())
}

func TestCodexAccessDeniedRefreshRequiresRTAndBoundsQueue(t *testing.T) {
	s, _, _, a := codexRefreshRecoveryFixture(t, func(w http.ResponseWriter, r *http.Request) { t.Error("no upstream call expected") })
	a.mu.Lock()
	a.RefreshToken = ""
	a.SessionToken = "session-only"
	a.mu.Unlock()
	require.False(t, s.RequestCodexAccessDeniedRefresh(a))
	a.mu.Lock()
	a.RefreshToken = "old-rt"
	a.mu.Unlock()
	s.accessDeniedRecovery.queue = make(chan int64, 1)
	s.accessDeniedRecovery.next = make(map[int64]time.Time)
	require.True(t, s.RequestCodexAccessDeniedRefresh(a))
	other := &Account{DBID: a.ID() + 1, AccessToken: "at", RefreshToken: "rt"}
	require.False(t, s.RequestCodexAccessDeniedRefresh(other), "full queue must return without waiting")
	require.Len(t, s.accessDeniedRecovery.next, 1)
}
