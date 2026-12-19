package auth

import (
	"context"
	"errors"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeRefreshTemporaryFailuresRetryWithoutLifetimeLimit(t *testing.T) {
	s, a := agentStoreFixture(t, 1)
	calls := 0
	key := "http://refresh-budget.invalid:80"
	client := &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		return siwcTestResponse(503, map[string]string{"error": "temporary"}), nil
	})}
	authClientPool.Store(codexAuthClientKey(key), &authPoolEntry{client: client})
	utlsAuthClientPool.Store(key, &utlsAuthPoolEntry{client: client})
	defer authClientPool.Delete(codexAuthClientKey(key))
	defer utlsAuthClientPool.Delete(key)
	for i := 0; i < 4; i++ {
		_, _, err := s.refreshNativeCredentials(t.Context(), a, "rt-native", "session-native", key, "")
		require.Error(t, err)
		_, _, err = s.refreshNativeCredentials(t.Context(), a, "rt-native", "session-native", key, "")
		require.ErrorContains(t, err, "一分钟")
		require.Equal(t, (i+1)*2, calls, "no immediate repeat during the retry interval")
		require.NoError(t, s.db.SetCredentialRefreshRetry(t.Context(), credentialRefreshScope("codex", "rt-native", "session-native"), time.Now().Add(-time.Second), false))
	}
	require.Equal(t, 8, calls, "each scheduled attempt can use RT and independent Session fallback")
	_, _, err := s.refreshNativeCredentials(WithManualCredentialRefresh(t.Context()), a, "rt-native", "session-native", key, "")
	require.Error(t, err)
	require.Equal(t, 10, calls)
	client.Transport = siwcTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() == TokenURL {
			return siwcTestResponse(400, map[string]string{"error": "invalid_grant"}), nil
		}
		return siwcTestResponse(200, map[string]interface{}{"accessToken": "session-recovery", "expires": time.Now().Add(time.Hour).Format(time.RFC3339)}), nil
	})
	got, _, err := s.refreshNativeCredentials(WithManualCredentialRefresh(t.Context()), a, "rt-native", "session-native", key, "")
	require.NoError(t, err)
	require.Equal(t, "session-recovery", got.AccessToken)
	require.Equal(t, 12, calls)
}

func TestSIWCRefreshRetriesBeyondOldLimitAndRecoversAutomatically(t *testing.T) {
	old := CurrentProxyPurposePolicy()
	defer SetProxyPurposePolicy(old)
	p := database.DefaultProxyPurposePolicy()
	p.SIWCRefresh = false
	SetProxyPurposePolicy(p)
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "siwc.db"))
	require.NoError(t, err)
	defer db.Close()
	v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_budget", Subject: "owner", AccessToken: "still-valid", RefreshToken: "rt", ExpiresAt: time.Now().Add(time.Minute), AuthorizationProfile: SIWCProfileOpenClaw}
	fields, err := SIWCCredentialFields(v)
	require.NoError(t, err)
	require.NoError(t, db.InsertSIWCRecord(t.Context(), &database.SIWCRecord{ID: "reg", ClientID: v.ClientID, Subject: v.Subject, Credentials: fields, ProxyURL: "http://dead.invalid:99"}))
	calls := 0
	success := false
	service := &SIWCService{DB: db, NewClient: func(proxy string) (*SIWCClient, error) {
		require.Empty(t, proxy)
		return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if success {
				return siwcTestResponse(200, map[string]interface{}{"access_token": "new", "refresh_token": "rotated", "expires_in": 3600, "token_type": "Bearer"}), nil
			}
			return nil, errors.New("network unavailable")
		})}}, nil
	}}
	clearBackoff := func(expired bool) {
		r, err := db.GetSIWCRecord(t.Context(), "reg")
		require.NoError(t, err)
		c, err := db.ClaimSIWCRecord(t.Context(), r.ID, r.Revision)
		require.NoError(t, err)
		v, err := SIWCCredentialsFromRecord(c)
		require.NoError(t, err)
		v.RefreshRetryAfter = time.Time{}
		if expired {
			v.ExpiresAt = time.Now().Add(-time.Minute)
		}
		f, _ := SIWCCredentialFields(v)
		require.NoError(t, db.SaveSIWCRecord(t.Context(), c, f, c.ProxyURL))
	}
	for i := 0; i < 4; i++ {
		got, _, err := service.Valid(t.Context(), "reg", "", "")
		require.NoError(t, err)
		require.Equal(t, "still-valid", got.AccessToken)
		clearBackoff(false)
	}
	require.Equal(t, 4, calls)
	clearBackoff(true)
	_, _, err = service.Valid(t.Context(), "reg", "", "")
	require.ErrorContains(t, err, "network unavailable")
	require.Equal(t, 5, calls)
	success = true
	clearBackoff(true)
	got, _, err := service.Valid(context.Background(), "reg", "", "")
	require.NoError(t, err)
	require.Equal(t, "new", got.AccessToken)
	require.Equal(t, 6, calls)
	require.Empty(t, got.RefreshError)
	require.True(t, got.RefreshRetryAfter.IsZero())
}

func TestSIWCModelDiagnosticDistinguishesCredentialCooldown(t *testing.T) {
	_, a := agentStoreFixture(t, 1)
	require.NoError(t, a.SIWCTestModelError("gpt-6-astra"))
	p := a.siwcPool()
	p.mu.Lock()
	p.agents[0].cooldown = time.Now().Add(time.Minute)
	p.mu.Unlock()
	for i := 0; i < 5; i++ {
		require.ErrorContains(t, a.SIWCTestModelError("gpt-6-astra"), "冷却")
	}
}

func TestSIWCValidTokenDoesNotDependOnEmptyProxyPool(t *testing.T) {
	s, a := agentStoreFixture(t, 1)
	s.SetProxyPoolEnabled(true)
	s.siwcClientFactory = func(string) (*SIWCClient, error) {
		t.Fatal("valid credential must not construct a refresh client")
		return nil, nil
	}
	got, _, err := s.SIWCAccountCredentialsAfterRejection(t.Context(), a, "")
	require.NoError(t, err)
	require.NotEmpty(t, got.AccessToken)
}

func TestNativeRefreshDirectPolicySkipsProxyAndResin(t *testing.T) {
	original := CurrentProxyPurposePolicy()
	defer SetProxyPurposePolicy(original)
	policy := original
	policy.NativeRefresh = false
	SetProxyPurposePolicy(policy)
	decorator := ResinRequestDecorator
	defer func() { ResinRequestDecorator = decorator }()
	ResinRequestDecorator = func(string, string) string { t.Fatal("disabled refresh proxy must bypass Resin"); return "" }
	calls := 0
	client := &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		switch r.URL.String() {
		case TokenURL:
			return siwcTestResponse(200, map[string]interface{}{"access_token": "new-at", "refresh_token": "new-rt", "expires_in": 3600}), nil
		case SessionURL:
			return siwcTestResponse(200, map[string]interface{}{"accessToken": "session-at", "expires": time.Now().Add(time.Hour).Format(time.RFC3339)}), nil
		default:
			t.Fatalf("unexpected URL %s", r.URL)
			return nil, nil
		}
	})}
	oldHTTP, hadHTTP := authClientPool.Load(codexAuthClientKey(""))
	oldUTLS, hadUTLS := utlsAuthClientPool.Load("")
	defer func() {
		if hadHTTP {
			authClientPool.Store(codexAuthClientKey(""), oldHTTP)
		} else {
			authClientPool.Delete(codexAuthClientKey(""))
		}
		if hadUTLS {
			utlsAuthClientPool.Store("", oldUTLS)
		} else {
			utlsAuthClientPool.Delete("")
		}
	}()
	authClientPool.Store(codexAuthClientKey(""), &authPoolEntry{client: client})
	utlsAuthClientPool.Store("", &utlsAuthPoolEntry{client: client})
	_, _, err := RefreshAccessToken(t.Context(), "rt", PurposeProxyURL(ProxyNativeRefresh, "http://dead.invalid:99"), "7")
	require.NoError(t, err)
	_, _, err = RefreshWithSessionToken(t.Context(), "session", PurposeProxyURL(ProxyNativeRefresh, "http://dead.invalid:99"), "7")
	require.NoError(t, err)
	require.Equal(t, 2, calls)
}
