package auth

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

type siwcReadWaitContext struct {
	context.Context
	waiting func()
}

func (c siwcReadWaitContext) Done() <-chan struct{} {
	c.waiting()
	return c.Context.Done()
}

func TestSIWCDispatchReadSharesOnlyBeforeSQL(t *testing.T) {
	for _, cancelFirst := range []bool{false, true} {
		name := "shared"
		if cancelFirst {
			name = "first_caller_canceled"
		}
		t.Run(name, func(t *testing.T) {
			store, _ := agentStoreFixtureAtPath(t, ":memory:", false, 4, 4)
			service := NewSIWCService(store.db)
			service.dispatchReads = &store.siwcDispatchReads
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			held, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			holder := make(chan error, 1)
			go func() {
				_, err := store.db.GetSIWCRecordForDispatch(ctx, "agent-1", func() { close(held); <-release })
				holder <- err
			}()
			select {
			case <-held:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			type reply struct {
				read siwcCredentialRead
				err  error
			}
			start := func(parent context.Context) <-chan reply {
				waiting, result := make(chan struct{}), make(chan reply, 1)
				request := siwcReadWaitContext{parent, sync.OnceFunc(func() { close(waiting) })}
				go func() { read, err := service.readCredential(request, "agent-0"); result <- reply{read, err} }()
				select {
				case <-waiting:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				return result
			}
			before := store.db.Stats().WaitCount
			first, cancelLeader := context.WithCancel(ctx)
			defer cancelLeader()
			leader := start(first)
			followers := make([]<-chan reply, 24)
			for i := range followers {
				followers[i] = start(ctx)
			}
			require.Eventually(t, func() bool { return store.db.Stats().WaitCount == before+1 }, time.Second, time.Millisecond)
			if cancelFirst {
				cancelLeader()
				require.ErrorIs(t, (<-leader).err, context.Canceled)
			}
			unblock()
			require.NoError(t, <-holder)
			if !cancelFirst {
				require.NoError(t, (<-leader).err)
			}
			for _, result := range followers {
				r := <-result
				require.NoError(t, r.err)
				require.Equal(t, "at-agent-0", r.read.credential.AccessToken)
				require.True(t, r.read.credential.PlanUsageEnabled())
				r.read.credential.Scopes[0] = "caller-private"
			}
			if !cancelFirst {
				require.Equal(t, before+1, store.db.Stats().WaitCount, "one database connection wait for the cohort")
			}
		})
	}
}

func TestSIWCDispatchReadObservesExternalRotationAndRevocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	s, a := agentStoreFixtureAtPath(t, path, false, 4, 4)
	other, err := database.New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { other.Close() })
	ctx := t.Context()
	first, err := s.AcquireSIWCAgent(ctx, a, "caller", "thread", "", "model")
	require.NoError(t, err)
	require.False(t, first.reusedBinding)
	id := first.RegistrationID
	first.Completed("caller", "first-response")
	first.Close()
	lease, err := s.AcquireSIWCAgent(ctx, a, "caller", "thread", "first-response", "model")
	require.NoError(t, err)
	defer lease.Close()
	require.True(t, lease.reusedBinding)
	require.Equal(t, id, lease.RegistrationID)
	ctx = WithSIWCAgentLease(ctx, lease)
	read := func() (*SIWCCredentials, int64, error) { return s.SIWCAccountCredentialsAfterRejection(ctx, a, "") }
	_, revision, err := read()
	require.NoError(t, err)
	before := s.schedulerMetrics.availabilitySignals.Load()
	pool := a.siwcPool()
	wakeup := pool.changed
	_, _, err = read()
	require.NoError(t, err)
	require.Equal(t, before, s.schedulerMetrics.availabilitySignals.Load())
	require.Equal(t, wakeup, pool.changed)
	update := func(rev int64, fields func(*SIWCCredentials)) {
		record, err := other.ClaimSIWCRecord(ctx, id, rev)
		require.NoError(t, err)
		v, err := SIWCCredentialsFromRecord(record)
		require.NoError(t, err)
		fields(v)
		values, err := SIWCCredentialFields(v)
		require.NoError(t, err)
		require.NoError(t, other.SaveSIWCRecord(ctx, record, values, record.ProxyURL))
	}
	update(revision, func(v *SIWCCredentials) { v.AccessToken = "changed-in-other-instance" })
	fresh, next, err := read()
	require.NoError(t, err)
	require.Equal(t, revision+1, next)
	require.Equal(t, "changed-in-other-instance", fresh.AccessToken)
	require.NotEqual(t, wakeup, pool.changed)
	require.Equal(t, before+1, s.schedulerMetrics.availabilitySignals.Load())
	update(next, func(v *SIWCCredentials) { v.ReauthorizationRequired = true })
	_, _, err = read()
	var refused *SIWCUpstreamError
	require.ErrorAs(t, err, &refused)
	require.Equal(t, "reauthorization_required", refused.Code)
}

func TestSIWCDispatchReadBindingScope(t *testing.T) {
	store, a := agentStoreFixture(t, 4, 4)
	ctx := t.Context()
	first, err := store.AcquireSIWCAgent(ctx, a, "owner", "thread", "", "model")
	require.NoError(t, err)
	require.False(t, first.reusedBinding)
	first.Completed("owner", "response-one")
	first.Close()
	for _, tc := range []struct {
		name, owner, session, previous string
		ctx                            context.Context
		bound                          bool
	}{
		{"session", "owner", "thread", "", ctx, true},
		{"response", "owner", "another-thread", "response-one", ctx, true},
		{"foreign", "another-owner", "thread", "response-one", ctx, false},
		{"explicit", "owner", "thread", "response-one", WithSIWCRegistration(ctx, first.RegistrationID), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := store.AcquireSIWCAgent(tc.ctx, a, tc.owner, tc.session, tc.previous, "model")
			require.NoError(t, err)
			defer l.Close()
			require.Equal(t, tc.bound, l.reusedBinding)
		})
	}
}
