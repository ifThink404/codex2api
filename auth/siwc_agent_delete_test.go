package auth

import (
	"context"
	"database/sql"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCAgentDeletePreservesActiveSiblingAndEmptyParent(t *testing.T) {
	s, a := agentStoreFixture(t, 1, 2)
	ctx := context.Background()
	active, err := s.AcquireSIWCAgent(WithSIWCRegistration(ctx, "agent-1"), a, "owner", "session", "", "model")
	require.NoError(t, err)
	defer active.Close()
	deleted, err := s.DeleteSIWCAgent(ctx, a.ID(), "agent-1")
	require.False(t, deleted)
	require.ErrorIs(t, err, ErrSIWCAgentInUse)
	deleted, err = s.DeleteSIWCAgent(ctx, a.ID(), "agent-0")
	require.True(t, deleted)
	require.NoError(t, err)
	require.Same(t, a, s.FindByID(a.ID()))
	rows, _ := a.SIWCAgentSnapshots()
	require.Len(t, rows, 1)
	require.Equal(t, "agent-1", rows[0].ID)
	require.Equal(t, 1, rows[0].Inflight)
	require.Equal(t, "agent-1", a.SIWCRegistrationID)
	_, err = s.AcquireSIWCAgent(WithSIWCRegistration(WithSIWCManualTest(ctx), "agent-0"), a, "admin", "", "", "model")
	require.Error(t, err, "explicit test must not use a deleted registration or its sibling")
	active.Close()
	deleted, err = s.DeleteSIWCAgent(ctx, a.ID(), "agent-1")
	require.True(t, deleted)
	require.NoError(t, err)
	require.False(t, a.UsesSIWCInference())
	require.Empty(t, a.SIWCAccessToken)
	require.Empty(t, a.SIWCRegistrationID)
	rows, _ = a.SIWCAgentSnapshots()
	require.Empty(t, rows)
	require.NoError(t, s.reloadDispatchAccountByID(ctx, a.ID()), "outbox must keep an empty parent and not revive deleted registrations")
	require.Same(t, a, s.FindByID(a.ID()))
	row, err := s.db.GetAccountByID(ctx, a.ID())
	require.NoError(t, err)
	reloaded := s.buildAccountFromRow(ctx, row, nil)
	require.NotNil(t, reloaded, "restart must still load the parent for account management and reauthorization")
	require.False(t, reloaded.UsesSIWCInference())
	require.False(t, reloaded.CodexBPSEnabled())
	rows, _ = reloaded.SIWCAgentSnapshots()
	require.Empty(t, rows)
}

func TestSIWCAgentDeleteLeaseFailureRestoresSelection(t *testing.T) {
	s, a := agentStoreFixture(t, 1)
	ctx := context.Background()
	record, err := s.db.ClaimSIWCRecord(ctx, "agent-0", 1)
	require.NoError(t, err)
	deleted, err := s.DeleteSIWCAgent(ctx, a.ID(), "agent-0")
	require.False(t, deleted)
	require.ErrorIs(t, err, database.ErrSIWCBusy)
	p := a.siwcPool()
	p.mu.Lock()
	require.False(t, p.agents[0].deleting)
	// Also check the reservation blocks new production and admin leases.
	p.agents[0].deleting = true
	p.mu.Unlock()
	for _, requestCtx := range []context.Context{ctx, WithSIWCManualTest(ctx)} {
		_, err = s.AcquireSIWCAgent(requestCtx, a, "owner", "", "", "model")
		require.ErrorContains(t, err, "no available SIWC agent")
	}
	p.mu.Lock()
	p.agents[0].deleting = false
	p.mu.Unlock()
	require.NoError(t, s.db.ReleaseSIWCRecord(ctx, record))
	deleted, err = s.DeleteSIWCAgent(ctx, a.ID(), "missing")
	require.False(t, deleted)
	require.ErrorIs(t, err, sql.ErrNoRows)
	lease, err := s.AcquireSIWCAgent(ctx, a, "owner", "", "", "model")
	require.NoError(t, err)
	lease.Close()
}
