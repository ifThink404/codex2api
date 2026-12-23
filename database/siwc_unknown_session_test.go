package database

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestSIWCUnknownSessionCounter(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "rounds.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("isolated PostgreSQL not configured")
				}
			}
			db, err := New(driver, dsn)
			require.NoError(t, err)
			t.Cleanup(func() { db.Close() })
			scope := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprint(time.Now().UnixNano()))))
			var first string
			for i := 1; i <= 100; i++ {
				limit := 100
				if i > 20 {
					limit = 3
				}
				value, err := db.NextSIWCConvergedSession(t.Context(), scope, limit)
				require.NoError(t, err)
				require.Equal(t, i, value.Iteration)
				require.Equal(t, 100, value.RoundLimit)
				if i == 1 {
					first = value.SessionID
					id, err := uuid.Parse(first)
					require.NoError(t, err)
					require.Equal(t, uuid.Version(7), id.Version())
				}
				require.Equal(t, first, value.SessionID)
			}
			// A second process/restart sees the same durable boundary.
			db2, err := New(driver, dsn)
			require.NoError(t, err)
			defer db2.Close()
			next, err := db2.NextSIWCConvergedSession(t.Context(), scope, 3)
			require.NoError(t, err)
			require.NotEqual(t, first, next.SessionID)
			require.Equal(t, 1, next.Iteration)
			require.Equal(t, 3, next.RoundLimit)
			for i := 2; i <= 3; i++ {
				v, err := db.NextSIWCConvergedSession(t.Context(), scope, 2)
				require.NoError(t, err)
				require.Equal(t, next.SessionID, v.SessionID)
				require.Equal(t, i, v.Iteration)
			}
			last, err := db.NextSIWCConvergedSession(t.Context(), scope, 2)
			require.NoError(t, err)
			require.NotEqual(t, next.SessionID, last.SessionID)
			require.Equal(t, 2, last.RoundLimit)
			var count int
			require.NoError(t, db.conn.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM siwc_unknown_sessions WHERE scope_key=$1`, scope).Scan(&count))
			require.Equal(t, 1, count)
			for _, limit := range []int{0, -1, 1000001} {
				_, err := db.NextSIWCConvergedSession(t.Context(), scope, limit)
				require.Error(t, err)
			}
		})
	}
}

func TestSIWCUnknownSessionConcurrentAllocation(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "concurrent.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("isolated PostgreSQL not configured")
				}
			}
			db, err := New(driver, dsn)
			require.NoError(t, err)
			defer db.Close()
			db2, err := New(driver, dsn)
			require.NoError(t, err)
			defer db2.Close()
			testSIWCUnknownSessionConcurrentAllocation(t, db, db2)
		})
	}
}

func testSIWCUnknownSessionConcurrentAllocation(t *testing.T, db, db2 *DB) {
	t.Helper()
	scope := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprint(t.Name(), time.Now().UnixNano()))))
	var mu sync.Mutex
	seen := map[string]map[int]bool{}
	var wg sync.WaitGroup
	for worker := range 20 {
		allocator := db
		if worker%2 == 1 {
			allocator = db2
		}
		wg.Go(func() {
			for range 20 {
				v, err := allocator.NextSIWCConvergedSession(t.Context(), scope, 100)
				if !assertNoCounterError(t, err) {
					return
				}
				mu.Lock()
				if seen[v.SessionID] == nil {
					seen[v.SessionID] = map[int]bool{}
				}
				if seen[v.SessionID][v.Iteration] {
					t.Errorf("duplicate iteration %d in session %s", v.Iteration, v.SessionID)
				}
				seen[v.SessionID][v.Iteration] = true
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	require.Len(t, seen, 4)
	for _, batch := range seen {
		require.Len(t, batch, 100)
	}
}
func assertNoCounterError(t *testing.T, err error) bool {
	t.Helper()
	if err != nil {
		t.Error(err)
		return false
	}
	return true
}

func TestSIWCUnknownSessionSettingsPersistAndMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	require.NoError(t, db.UpdateSystemSettings(t.Context(), &SystemSettings{}))
	s, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.False(t, s.SIWCUnknownSessionEnabled)
	require.Equal(t, 100, s.SIWCUnknownSessionRounds)
	s.SIWCUnknownSessionEnabled = true
	s.SIWCUnknownSessionRounds = 17
	require.NoError(t, db.UpdateSystemSettings(t.Context(), s))
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	s, err = db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.True(t, s.SIWCUnknownSessionEnabled)
	require.Equal(t, 17, s.SIWCUnknownSessionRounds)
	_, err = db.conn.Exec(`ALTER TABLE system_settings DROP COLUMN siwc_unknown_session_enabled`)
	require.NoError(t, err)
	_, err = db.conn.Exec(`ALTER TABLE system_settings DROP COLUMN siwc_unknown_session_rounds`)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	s, err = db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.False(t, s.SIWCUnknownSessionEnabled)
	require.Equal(t, 100, s.SIWCUnknownSessionRounds)
}

func TestSIWCUnknownSessionPostgresSettings(t *testing.T) {
	dsn := os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("isolated PostgreSQL not configured")
	}
	db, err := New("postgres", dsn)
	require.NoError(t, err)
	defer db.Close()
	require.NoError(t, db.UpdateSystemSettings(t.Context(), &SystemSettings{}))
	s, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.False(t, s.SIWCUnknownSessionEnabled)
	require.Equal(t, 100, s.SIWCUnknownSessionRounds)
	s.SIWCUnknownSessionEnabled, s.SIWCUnknownSessionRounds = true, 17
	require.NoError(t, db.UpdateSystemSettings(t.Context(), s))
	db2, err := New("postgres", dsn)
	require.NoError(t, err)
	defer db2.Close()
	s, err = db2.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.True(t, s.SIWCUnknownSessionEnabled)
	require.Equal(t, 17, s.SIWCUnknownSessionRounds)
}

func BenchmarkSIWCUnknownSessionAllocation(b *testing.B) {
	db, err := New("sqlite", filepath.Join(b.TempDir(), "rounds.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	scope := fmt.Sprintf("%x", sha256.Sum256([]byte(b.Name())))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := db.NextSIWCConvergedSession(context.Background(), scope, 100); err != nil {
			b.Fatal(err)
		}
	}
}
