package database

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCConvergedSessionDoesNotLoadOrRewriteLegacyState(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "minimal.db"))
	require.NoError(t, err)
	defer db.Close()
	scope := fmt.Sprintf("%064x", time.Now().UnixNano())
	first, err := db.NextSIWCUnknownSession(t.Context(), scope, 100, "credential")
	require.NoError(t, err)
	require.NoError(t, db.SaveSIWCSessionTurnState(t.Context(), scope, "credential", first, "old-upstream-state"))
	var before, after string
	require.NoError(t, db.conn.QueryRowContext(t.Context(), `SELECT turn_state FROM siwc_unknown_sessions WHERE scope_key=$1`, scope).Scan(&before))
	next, err := db.NextSIWCConvergedSession(t.Context(), scope, 100, "credential")
	require.NoError(t, err)
	require.Equal(t, first.SessionID, next.SessionID)
	require.Equal(t, 2, next.Iteration)
	require.Empty(t, next.TurnState)
	require.NoError(t, db.conn.QueryRowContext(t.Context(), `SELECT turn_state FROM siwc_unknown_sessions WHERE scope_key=$1`, scope).Scan(&after))
	require.Equal(t, before, after, "inference does not update legacy state storage")
}

func TestSIWCSessionTurnStatePersistence(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "state.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("isolated PostgreSQL not configured")
				}
			}
			db, err := New(driver, dsn)
			require.NoError(t, err)
			defer db.Close()
			scope := fmt.Sprintf("%064x", time.Now().UnixNano())
			first, err := db.NextSIWCUnknownSession(t.Context(), scope, 4, "credential-a")
			require.NoError(t, err)
			require.Empty(t, first.TurnState)
			require.NoError(t, db.SaveSIWCSessionTurnState(t.Context(), scope, "credential-a", first, "real-upstream-state"))
			var ciphertext string
			require.NoError(t, db.conn.QueryRow(`SELECT turn_state FROM siwc_unknown_sessions WHERE scope_key=$1`, scope).Scan(&ciphertext))
			require.NotContains(t, ciphertext, "real-upstream-state")
			// A second instance reads the same encrypted state with no separate lookup.
			db2, err := New(driver, dsn)
			require.NoError(t, err)
			defer db2.Close()
			second, err := db2.NextSIWCUnknownSession(t.Context(), scope, 4, "credential-a")
			require.NoError(t, err)
			require.Equal(t, "real-upstream-state", second.TurnState)
			encoded, err := json.Marshal(second)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "real-upstream-state")
			require.NoError(t, db2.SaveSIWCSessionTurnState(t.Context(), scope, "credential-a", second, "newer-state"))
			require.NoError(t, db.SaveSIWCSessionTurnState(t.Context(), scope, "credential-a", first, "late-old-state"))
			third, err := db.NextSIWCUnknownSession(t.Context(), scope, 4, "credential-a")
			require.NoError(t, err)
			require.Equal(t, "newer-state", third.TurnState)
			_, err = db.conn.Exec(`UPDATE siwc_unknown_sessions SET turn_state_expires=1 WHERE scope_key=$1`, scope)
			require.NoError(t, err)
			fourth, err := db.NextSIWCUnknownSession(t.Context(), scope, 4, "credential-a")
			require.NoError(t, err)
			require.Empty(t, fourth.TurnState)
			require.NoError(t, db.SaveSIWCSessionTurnState(t.Context(), scope, "credential-a", fourth, "at-boundary"))
			rotated, err := db.NextSIWCUnknownSession(t.Context(), scope, 4, "credential-a")
			require.NoError(t, err)
			require.NotEqual(t, first.SessionID, rotated.SessionID)
			require.Empty(t, rotated.TurnState)
			require.NoError(t, db.SaveSIWCSessionTurnState(t.Context(), scope, "credential-a", fourth, "late-batch"))
			require.NoError(t, db.SaveSIWCSessionTurnState(t.Context(), scope, "credential-a", rotated, "current-batch"))
			replaced, err := db.NextSIWCUnknownSession(t.Context(), scope, 4, "credential-b")
			require.NoError(t, err)
			require.NotEqual(t, rotated.SessionID, replaced.SessionID)
			require.Equal(t, 1, replaced.Iteration)
			require.Empty(t, replaced.TurnState)
			require.NoError(t, db.SaveSIWCSessionTurnState(t.Context(), scope, "credential-a", rotated, "old-credential"))
			next, err := db2.NextSIWCUnknownSession(t.Context(), scope, 4, "credential-b")
			require.NoError(t, err)
			require.Empty(t, next.TurnState)
			// Concurrent completions retain the state from the latest assigned request.
			var wg sync.WaitGroup
			for i := 1; i <= next.Iteration; i++ {
				request := next
				request.Iteration = i
				wg.Go(func() {
					if err := db.SaveSIWCSessionTurnState(t.Context(), scope, "credential-b", request, fmt.Sprint("state-", request.Iteration)); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			latest, err := db.NextSIWCUnknownSession(t.Context(), scope, 4, "credential-b")
			require.NoError(t, err)
			require.Equal(t, "state-2", latest.TurnState)
			for _, bad := range []string{"", "invalid\r\nheader", "null\x00byte", "invalid\x7f", " ", strings.Repeat("x", 16385)} {
				require.Error(t, db.SaveSIWCSessionTurnState(t.Context(), scope, "credential-b", latest, bad))
			}
		})
	}
}

func BenchmarkSIWCSessionTurnStateAllocation(b *testing.B) {
	db, err := New("sqlite", filepath.Join(b.TempDir(), "state.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	scope := fmt.Sprintf("%064x", time.Now().UnixNano())
	first, err := db.NextSIWCUnknownSession(b.Context(), scope, MaxSIWCUnknownSessionRounds, "credential")
	if err != nil {
		b.Fatal(err)
	}
	if err := db.SaveSIWCSessionTurnState(b.Context(), scope, "credential", first, strings.Repeat("x", 292)); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := db.NextSIWCUnknownSession(b.Context(), scope, MaxSIWCUnknownSessionRounds, "credential"); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSIWCSessionTurnStateUpgrade(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "upgrade.db"))
	require.NoError(t, err)
	defer db.Close()
	scope := fmt.Sprintf("%064x", time.Now().UnixNano())
	first, err := db.NextSIWCUnknownSession(t.Context(), scope, 100)
	require.NoError(t, err)
	for _, column := range []string{"credential_owner", "turn_state", "turn_state_iteration", "turn_state_expires"} {
		_, err = db.conn.Exec(`ALTER TABLE siwc_unknown_sessions DROP COLUMN ` + column)
		require.NoError(t, err)
	}
	require.NoError(t, db.ensureSIWCUnknownSessionSchema(t.Context()))
	second, err := db.NextSIWCUnknownSession(t.Context(), scope, 100)
	require.NoError(t, err)
	require.Equal(t, first.SessionID, second.SessionID)
	require.Equal(t, 2, second.Iteration)
	require.Empty(t, second.TurnState)
}
