package database

import (
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTurnStateCurrentHeadRestoresAllOldAliasesAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "head.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	binding := CodexTurnStateBinding{Scope: "caller-thread-turn", RootKey: "root", AccountID: 7, AccountHash: "owner"}
	a, err := db.IssueCodexTurnState(t.Context(), binding, "state-a")
	require.NoError(t, err)
	b, err := db.IssueCodexTurnState(t.Context(), binding, "older-client-alias")
	require.NoError(t, err)
	current, status, err := db.AdvanceCodexTurnState(t.Context(), a, "state-b")
	require.NoError(t, err)
	require.Equal(t, "updated", status)
	require.EqualValues(t, 1, current.Version)
	require.Equal(t, a.Alias, current.Alias)
	for _, alias := range []string{a.Alias, b.Alias} {
		r, found, err := db.ReadCodexTurnState(t.Context(), alias)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, "state-b", r.Real)
		require.Equal(t, alias, r.Alias)
	}
	same, status, err := db.AdvanceCodexTurnState(t.Context(), current, "state-b")
	require.NoError(t, err)
	require.Equal(t, "unchanged", status)
	require.Equal(t, current.Version, same.Version)
	current, status, err = db.AdvanceCodexTurnState(t.Context(), current, "state-c")
	require.NoError(t, err)
	require.Equal(t, "updated", status)
	require.EqualValues(t, 2, current.Version)
	encoded, err := json.Marshal(binding)
	require.NoError(t, err)
	var ciphertext string
	require.NoError(t, db.conn.QueryRow(`SELECT ciphertext FROM codex_turn_state_heads WHERE binding=$1`, string(encoded)).Scan(&ciphertext))
	require.NotContains(t, ciphertext, "state-c")
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	r, found, err := db.ReadCodexTurnState(t.Context(), b.Alias)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "state-c", r.Real)
	require.EqualValues(t, 2, r.Version)
	_, err = db.conn.Exec(`UPDATE codex_turn_states SET expires_at=$1 WHERE alias=$2`, time.Now().Add(-time.Hour).Unix(), a.Alias)
	require.NoError(t, err)
	_, found, err = db.ReadCodexTurnState(t.Context(), a.Alias)
	require.NoError(t, err)
	require.False(t, found, "live head must not resurrect expired alias")
	_, err = db.conn.Exec(`UPDATE codex_turn_state_heads SET version=version+1 WHERE binding=$1`, string(encoded))
	require.NoError(t, err)
	_, found, err = db.ReadCodexTurnState(t.Context(), b.Alias)
	require.Error(t, err)
	require.False(t, found, "version is authenticated with ciphertext")
}

func TestTurnStateCurrentHeadIsolationAndAliasAuthentication(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "head.db"))
	require.NoError(t, err)
	defer db.Close()
	binding := CodexTurnStateBinding{Scope: "caller-thread-turn", RootKey: "root", AccountID: 7, AccountHash: "owner"}
	a, err := db.IssueCodexTurnState(t.Context(), binding, "state-a")
	require.NoError(t, err)
	_, _, err = db.AdvanceCodexTurnState(t.Context(), a, "state-new")
	require.NoError(t, err)
	for _, other := range []CodexTurnStateBinding{
		{Scope: "other-caller-thread-turn", RootKey: "root", AccountID: 7, AccountHash: "owner"},
		{Scope: binding.Scope, RootKey: "other-root", AccountID: 7, AccountHash: "owner"},
		{Scope: binding.Scope, RootKey: "root", AccountID: 8, AccountHash: "owner-2"},
		{Scope: binding.Scope, RootKey: "root", AccountID: 7, AccountHash: "new-owner"},
		{Scope: binding.Scope, RootKey: "root", AccountID: 7, AccountHash: "owner", Generation: 2},
	} {
		b, err := db.IssueCodexTurnState(t.Context(), other, "other-original")
		require.NoError(t, err)
		_, _, err = db.AdvanceCodexTurnState(t.Context(), b, "other-new")
		require.NoError(t, err)
		r, found, err := db.ReadCodexTurnState(t.Context(), a.Alias)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, "state-new", r.Real)
		encoded, err := json.Marshal(other)
		require.NoError(t, err)
		_, err = db.conn.Exec(`UPDATE codex_turn_states SET binding=$1 WHERE alias=$2`, string(encoded), a.Alias)
		require.NoError(t, err)
		_, found, err = db.ReadCodexTurnState(t.Context(), a.Alias)
		require.Error(t, err)
		require.False(t, found, "must authenticate old alias before following a different head")
		original, _ := json.Marshal(binding)
		_, err = db.conn.Exec(`UPDATE codex_turn_states SET binding=$1 WHERE alias=$2`, string(original), a.Alias)
		require.NoError(t, err)
	}
}

func TestTurnStateCurrentHeadConcurrentInstancesDoNotRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "head.db")
	first, err := New("sqlite", path)
	require.NoError(t, err)
	defer first.Close()
	second, err := New("sqlite", path)
	require.NoError(t, err)
	defer second.Close()
	a, err := first.IssueCodexTurnState(t.Context(), CodexTurnStateBinding{Scope: "scope", AccountID: 7}, "initial")
	require.NoError(t, err)
	base, _, err := first.AdvanceCodexTurnState(t.Context(), a, "initial")
	require.NoError(t, err)
	var wg sync.WaitGroup
	results := make([]CodexTurnStateRecord, 12)
	statuses := make([]string, 12)
	errs := make([]error, 12)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			db := first
			if i%2 != 0 {
				db = second
			}
			results[i], statuses[i], errs[i] = db.AdvanceCodexTurnState(t.Context(), base, string(rune('a'+i)))
		}(i)
	}
	wg.Wait()
	updated := 0
	for i, result := range results {
		require.NoError(t, errs[i])
		require.EqualValues(t, 2, result.Version)
		require.Equal(t, results[0].Real, result.Real)
		if statuses[i] == "updated" {
			updated++
		} else {
			require.Equal(t, "skipped_stale", statuses[i])
		}
	}
	require.Equal(t, 1, updated)
	latest, found, err := second.ReadCodexTurnState(t.Context(), a.Alias)
	require.NoError(t, err)
	require.True(t, found)
	next, status, err := second.AdvanceCodexTurnState(t.Context(), latest, "next")
	require.NoError(t, err)
	require.Equal(t, "updated", status)
	require.EqualValues(t, 3, next.Version)
}
