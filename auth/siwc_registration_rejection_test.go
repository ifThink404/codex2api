package auth

import (
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestSIWCRegistrationRejectionOnlyAffectsSentGrant(t *testing.T) {
	for _, code := range []string{"token_revoked", "token_invalidated", "invalid_grant", "unauthorized"} {
		t.Run(code, func(t *testing.T) {
			ctx := t.Context()
			s, a := agentStoreFixture(t, 5, 5)
			l, err := s.AcquireSIWCAgent(ctx, a, "o", "s", "", "model")
			require.NoError(t, err)
			require.Equal(t, "agent-0", l.RegistrationID)
			old := l.credentialRevision.Load()
			require.True(t, l.CredentialFailure(code, 401))
			require.True(t, l.CredentialFailure(code, 401))
			l.Close()
			require.True(t, a.IsAvailable())
			require.False(t, a.IsBanned())
			r, err := s.db.GetSIWCRecord(ctx, l.RegistrationID)
			require.NoError(t, err)
			got, err := SIWCCredentialsFromRecord(r)
			require.NoError(t, err)
			final := code != "unauthorized"
			require.Equal(t, final, got.ReauthorizationRequired)
			require.Equal(t, "at-agent-0", got.AccessToken)
			if final {
				require.Equal(t, old+1, r.Revision)
			} else {
				require.Equal(t, old, r.Revision)
			}
			replacement, err := s.AcquireSIWCAgent(ctx, a, "o", "s", "", "model")
			require.NoError(t, err)
			require.Equal(t, "agent-1", replacement.RegistrationID)
			replacement.Close()
			s.Stop()
			restarted := NewStore(s.db, nil, &database.SystemSettings{MaxConcurrency: 5})
			defer restarted.Stop()
			require.NoError(t, restarted.LoadAccountByID(ctx, a.ID()))
			after := restarted.FindByID(a.ID())
			require.True(t, after.IsAvailable())
			snapshots, _ := after.SIWCAgentSnapshots()
			require.Equal(t, "ready", snapshots[1].Status)
			if final {
				require.Equal(t, "reauthorization_required", snapshots[0].Status)
			} else {
				require.Equal(t, "ready", snapshots[0].Status)
			}
		})
	}
}
func TestSIWCRegistrationRejectIgnoresNewRevisionAndRefreshLease(t *testing.T) {
	ctx := t.Context()
	s, a := agentStoreFixture(t, 5, 5)
	l, err := s.AcquireSIWCAgent(ctx, a, "o", "s", "", "model")
	require.NoError(t, err)
	defer l.Close()
	old := l.credentialRevision.Load()
	r, err := s.db.ClaimSIWCRecord(ctx, l.RegistrationID, old)
	require.NoError(t, err)
	changed, err := s.db.MarkSIWCRegistrationRejected(ctx, a.ID(), l.RegistrationID, old)
	require.NoError(t, err)
	require.False(t, changed)
	r.Credentials["access_token"] = "new-grant"
	require.NoError(t, s.db.SaveSIWCRecord(ctx, r, r.Credentials, r.ProxyURL))
	require.NoError(t, s.ReloadSIWCAccount(ctx, a.ID()))
	require.True(t, l.CredentialFailure("token_revoked", 401))
	changed, err = s.db.MarkSIWCRegistrationRejected(ctx, a.ID(), l.RegistrationID, old)
	require.NoError(t, err)
	require.False(t, changed)
	row, err := s.db.GetSIWCRecord(ctx, l.RegistrationID)
	require.NoError(t, err)
	after, err := SIWCCredentialsFromRecord(row)
	require.NoError(t, err)
	require.Equal(t, "new-grant", after.AccessToken)
	require.False(t, after.ReauthorizationRequired)
	l.pool.mu.Lock()
	healthy := l.agent.healthy(time.Now())
	l.pool.mu.Unlock()
	require.True(t, healthy)
}
