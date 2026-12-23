package auth

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCGatewayCredentialIdentitySurvivesDispatchAndRefresh(t *testing.T) {
	store, account := agentStoreFixture(t, 2, 2)
	id := "agent-1"
	ctx := WithSIWCRegistration(t.Context(), id)
	lease, err := store.AcquireSIWCAgent(ctx, account, "owner", "stable-session", "", "gpt-6-astra")
	require.NoError(t, err)
	require.NotNil(t, lease)
	defer lease.Close()
	require.Equal(t, account.ID(), lease.ParentAccountID)
	require.Equal(t, id, lease.RegistrationID)
	// A dispatch credential is derived from the record, regardless of the
	// presence of the lease, and a fresh token keeps the same proven pair.
	for _, call := range []bool{false, true} {
		callCtx := ctx
		if call {
			callCtx = WithSIWCAgentLease(ctx, lease)
		}
		v, _, err := store.SIWCAccountCredentialsAfterRejection(callCtx, account, "")
		require.NoError(t, err)
		require.Equal(t, id, v.RegistrationID)
		require.Equal(t, account.ID(), v.RegistrationAccountID)
	}
	r, err := store.db.GetSIWCRecordForDispatch(ctx, id, func() {})
	require.NoError(t, err)
	require.Equal(t, account.ID(), r.BoundAccountID)
	s := NewSIWCService(store.db)
	s.NewClient = func(string) (*SIWCClient, error) {
		return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(*http.Request) (*http.Response, error) {
			return siwcTestResponse(200, map[string]interface{}{"access_token": "new-version", "refresh_token": "new-refresh", "token_type": "Bearer", "expires_in": 3600}), nil
		})}}, nil
	}
	v, _, err := s.Valid(ctx, id, "", "at-"+id)
	require.NoError(t, err)
	require.Equal(t, "new-version", v.AccessToken)
	require.Equal(t, id, v.RegistrationID)
	require.Equal(t, account.ID(), v.RegistrationAccountID)
	fields, err := SIWCCredentialFields(v)
	require.NoError(t, err)
	require.NotContains(t, fields, "RegistrationID")
	require.NotContains(t, fields, "RegistrationAccountID")
}
