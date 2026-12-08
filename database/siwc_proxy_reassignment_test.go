package database

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCReassignmentRanking(t *testing.T) {
	loads := map[int64]int64{1: 5, 2: 3, 3: 9, 4: 2, 5: 1, 6: 1}
	for _, tc := range []struct {
		nodeIDs, previous, want []int64
		count                   int
	}{
		{[]int64{1, 2, 3, 4, 5, 6}, []int64{5, 6}, []int64{4, 2}, 2},
		{[]int64{1, 2, 3}, []int64{1, 2}, []int64{3, 2}, 2},
		{[]int64{4, 5}, []int64{5, 4}, []int64{5, 4}, 5},
		{[]int64{4, 5}, []int64{5, 8}, []int64{4, 5}, 5},
		{[]int64{4, 5, 6}, nil, []int64{5, 6}, 2},
	} {
		require.Equal(t, tc.want, reassignedSIWCProxyIDs(tc.nodeIDs, tc.previous, loads, tc.count))
	}
}

func TestSIWCReassignmentFromSameSnapshot(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "reassign.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("isolated PostgreSQL DSN not configured")
				}
			}
			db, err := New(driver, dsn)
			require.NoError(t, err)
			defer db.Close()
			second := db
			if driver == "postgres" {
				second, err = New(driver, dsn)
				require.NoError(t, err)
				defer second.Close()
			}
			ctx := t.Context()
			old, err := db.GetSIWCProxyPoolSettings(ctx, ProxyPoolNormal)
			require.NoError(t, err)
			defer func() {
				_, err := db.UpdateSIWCProxyPoolSettings(ctx, ProxyPoolNormal, &old.Enabled, &old.ExitsPerAgent)
				require.NoError(t, err)
			}()
			_, err = db.UpdateSIWCProxyPoolSettings(ctx, ProxyPoolNormal, new(true), new(1))
			require.NoError(t, err)
			agent := fmt.Sprintf("rotate-%d", time.Now().UnixNano())
			_, parent, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: agent, ClientID: agent, Subject: agent, Credentials: map[string]any{"email": agent + "@example.test", "access_token": "at", "refresh_token": "rt"}}, 0)
			require.NoError(t, err)
			var first int64
			for i := range 3 {
				id, err := db.InsertProxy(ctx, fmt.Sprintf("http://%s-%d.example.test:80", agent, i), agent, ProxyPoolNormal)
				require.NoError(t, err)
				if i == 0 {
					first = id
				}
			}
			expected := []int64{first}
			require.NoError(t, db.PatchSIWCAgent(ctx, parent, agent, map[string]any{"proxy_ids": expected, "label": "stable"}))
			type outcome struct {
				res SIWCProxyReassignment
				err error
			}
			start := make(chan struct{})
			done := make(chan outcome, 2)
			for _, writer := range []*DB{db, second} {
				go func() {
					<-start
					result, err := writer.ReassignSIWCProxyGroup(ctx, parent, agent, ProxyPoolNormal, expected)
					done <- outcome{result, err}
				}()
			}
			close(start)
			a, b := <-done, <-done
			require.NoError(t, a.err)
			require.NoError(t, b.err)
			require.NotEqual(t, a.res.Changed, b.res.Changed)
			require.Equal(t, !a.res.Changed, a.res.Stale)
			require.Equal(t, !b.res.Changed, b.res.Stale)
			require.Equal(t, a.res.IDs, b.res.IDs)
			require.NotEqual(t, expected, a.res.IDs)
			records, err := second.ListSIWCAgents(ctx, parent)
			require.NoError(t, err)
			require.Len(t, records, 1)
			require.Equal(t, a.res.IDs, records[0].Settings.ProxyIDs)
			require.Equal(t, "stable", records[0].Settings.Label)
		})
	}
}

func TestSIWCReassignmentTransactions(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "groups.db"))
	require.NoError(t, err)
	defer db.Close()
	ctx := t.Context()
	const agent = "group-test"
	_, parent, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: agent, ClientID: agent, Subject: agent, Credentials: map[string]any{"email": "test@example.test", "access_token": "at", "refresh_token": "rt"}}, 0)
	require.NoError(t, err)
	var candidates []int64
	for i := range 4 {
		address := fmt.Sprintf("http://p%d.example.test:80", i)
		id, err := db.InsertProxy(ctx, address, "node", ProxyPoolNormal)
		require.NoError(t, err)
		switch i {
		case 2:
			require.NoError(t, db.UpdateProxy(ctx, id, nil, nil, new(false)))
		case 3:
			require.NoError(t, db.UpdateProxyTestResult(ctx, id, address, "error", "", "", 0))
		default:
			candidates = append(candidates, id)
		}
	}
	_, err = db.UpdateSIWCProxyPoolSettings(ctx, ProxyPoolNormal, new(true), new(1))
	require.NoError(t, err)
	require.NoError(t, db.PatchSIWCAgent(ctx, parent, agent, map[string]any{"proxy_ids": candidates[:1], "local_proxy_id": 98, "extra_setting": "preserved"}))
	read := func() string {
		var settings string
		require.NoError(t, db.conn.QueryRowContext(ctx, "SELECT settings FROM siwc_accounts WHERE registration_id=$1", agent).Scan(&settings))
		return settings
	}
	before := read()
	_, err = db.conn.ExecContext(ctx, `CREATE TRIGGER fail_reassignment BEFORE INSERT ON scheduler_outbox BEGIN SELECT RAISE(ABORT, 'outbox failure'); END`)
	require.NoError(t, err)
	_, err = db.ReassignSIWCProxyGroup(ctx, parent, agent, ProxyPoolNormal, nil)
	require.Error(t, err)
	require.Equal(t, before, read())
	_, err = db.conn.ExecContext(ctx, "DROP TRIGGER fail_reassignment")
	require.NoError(t, err)
	type outcome struct {
		res SIWCProxyReassignment
		err error
	}
	done := make(chan outcome, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			result, err := db.ReassignSIWCProxyGroup(ctx, parent, agent, ProxyPoolNormal, nil)
			done <- outcome{result, err}
		}()
	}
	close(start)
	var ids []int64
	for range 2 {
		out := <-done
		require.NoError(t, out.err)
		require.True(t, out.res.Changed)
		ids = append(ids, out.res.IDs...)
	}
	require.ElementsMatch(t, candidates, ids)
	require.JSONEq(t, before, read(), "two serialized rotations preserve the other pool and unknown settings")
}
