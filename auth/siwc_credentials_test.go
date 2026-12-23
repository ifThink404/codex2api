package auth

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCRefreshFailureBackoffAndReauthorization(t *testing.T) {
	for _, status := range []int{400, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			db, err := database.New("sqlite", filepath.Join(t.TempDir(), "siwc.db"))
			require.NoError(t, err)
			defer db.Close()
			v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_test", Subject: "owner", AccessToken: "old", RefreshToken: "old-rt", IDToken: "verified", ExpiresAt: time.Now().Add(-time.Minute), AuthorizationProfile: SIWCProfileOpenClaw}
			fields, err := SIWCCredentialFields(v)
			require.NoError(t, err)
			require.NoError(t, db.InsertSIWCRecord(context.Background(), &database.SIWCRecord{ID: "reg", ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}))
			var calls atomic.Int32
			service := &SIWCService{DB: db, NewClient: func(string) (*SIWCClient, error) {
				return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(*http.Request) (*http.Response, error) {
					calls.Add(1)
					code := "temporarily_unavailable"
					if status == 400 {
						code = "invalid_grant"
					}
					return siwcTestResponse(status, map[string]string{"error": code}), nil
				})}}, nil
			}}
			for i := 0; i < 2; i++ {
				_, _, err = service.Valid(context.Background(), "reg", "", "")
				require.Error(t, err)
			}
			require.EqualValues(t, 1, calls.Load())
			r, err := db.GetSIWCRecord(context.Background(), "reg")
			require.NoError(t, err)
			got, err := SIWCCredentialsFromRecord(r)
			require.NoError(t, err)
			require.Equal(t, status == 400, got.ReauthorizationRequired)
			require.True(t, got.RefreshRetryAfter.After(time.Now()))
			require.Equal(t, "old-rt", got.RefreshToken)
		})
	}
}

func TestSIWCServiceSerializesCrossInstanceRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "siwc.db")
	db, err := database.New("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	other, err := database.New("sqlite", path)
	require.NoError(t, err)
	defer other.Close()
	v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_test", Subject: "owner", AccessToken: "expired", RefreshToken: "refresh", IDToken: "verified-identity", Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}, AuthorizationProfile: SIWCProfileOpenClaw, ExpiresAt: time.Now().Add(-time.Minute)}
	fields, err := SIWCCredentialFields(v)
	require.NoError(t, err)
	require.NoError(t, db.InsertSIWCRecord(ctx, &database.SIWCRecord{ID: "reg", ClientID: v.ClientID, Subject: v.Subject, Credentials: fields, ProxyURL: "socks5://proxy.invalid:1080"}))
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	factory := func(proxy string) (*SIWCClient, error) {
		require.Equal(t, "socks5://proxy.invalid:1080", proxy)
		return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			if calls.Load() == 1 {
				close(entered)
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
			}
			return siwcTestResponse(200, map[string]interface{}{"access_token": "current", "refresh_token": "rotated", "token_type": "Bearer", "expires_in": 3600}), nil
		})}}, nil
	}
	services := []*SIWCService{{DB: db, NewClient: factory}, {DB: other, NewClient: factory}}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			next, revision, err := services[i%2].Valid(ctx, "reg", "", "expired")
			if err != nil {
				t.Error(err)
				return
			}
			if next.AccessToken != "current" || revision != 2 {
				t.Errorf("unexpected refreshed credential revision %d", revision)
			}
		}()
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("refresh did not begin")
	}
	close(release)
	wg.Wait()
	require.EqualValues(t, 1, calls.Load())
	stored, err := db.GetSIWCRecord(ctx, "reg")
	require.NoError(t, err)
	require.Equal(t, "rotated", stored.Credentials["refresh_token"])
	require.Empty(t, stored.LeaseID)
}

func TestSIWCServiceCancelledLeaseWaitSendsNothing(t *testing.T) {
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "siwc.db"))
	require.NoError(t, err)
	defer db.Close()
	v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_test", Subject: "owner", RefreshToken: "refresh"}
	fields, err := SIWCCredentialFields(v)
	require.NoError(t, err)
	require.NoError(t, db.InsertSIWCRecord(context.Background(), &database.SIWCRecord{ID: "reg", ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}))
	claimed, err := db.ClaimSIWCRecord(context.Background(), "reg", 1)
	require.NoError(t, err)
	defer db.ReleaseSIWCRecord(context.Background(), claimed)
	service := &SIWCService{DB: db, NewClient: func(string) (*SIWCClient, error) {
		t.Error("waiter must not send refresh")
		return nil, context.Canceled
	}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = service.Valid(ctx, "reg", "", "")
	require.ErrorIs(t, err, context.Canceled)
}
