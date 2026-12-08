package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Count SQL at the driver boundary: a missing lock must still be read on every
// request, but schema initialization must not become a serialized request stage.
type promptLockSQLProbe struct {
	execs   atomic.Int64
	queries atomic.Int64
	onExec  func(context.Context, string) error
}

type promptLockProbeDriver struct{ probe *promptLockSQLProbe }
type promptLockProbeConnector struct{ probe *promptLockSQLProbe }
type promptLockProbeConn struct{ probe *promptLockSQLProbe }
type promptLockProbeRows struct{}

func (d promptLockProbeDriver) Open(string) (driver.Conn, error) {
	return &promptLockProbeConn{probe: d.probe}, nil
}
func (c promptLockProbeConnector) Connect(context.Context) (driver.Conn, error) {
	return &promptLockProbeConn{probe: c.probe}, nil
}
func (c promptLockProbeConnector) Driver() driver.Driver {
	return promptLockProbeDriver{probe: c.probe}
}
func (*promptLockProbeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected Prepare")
}
func (*promptLockProbeConn) Close() error { return nil }
func (*promptLockProbeConn) Begin() (driver.Tx, error) {
	return nil, errors.New("unexpected Begin")
}
func (c *promptLockProbeConn) ExecContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.probe.execs.Add(1)
	if c.probe.onExec != nil {
		if err := c.probe.onExec(ctx, query); err != nil {
			return nil, err
		}
	}
	return driver.RowsAffected(0), nil
}
func (c *promptLockProbeConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	c.probe.queries.Add(1)
	return promptLockProbeRows{}, nil
}
func (promptLockProbeRows) Columns() []string         { return []string{"id"} }
func (promptLockProbeRows) Close() error              { return nil }
func (promptLockProbeRows) Next([]driver.Value) error { return io.EOF }

func newPromptLockProbeDB(t testing.TB, probe *promptLockSQLProbe) *DB {
	t.Helper()
	conn := sql.OpenDB(promptLockProbeConnector{probe: probe})
	conn.SetMaxOpenConns(32)
	conn.SetMaxIdleConns(32)
	t.Cleanup(func() { _ = conn.Close() })
	return &DB{conn: conn, driver: "postgres"}
}

func TestPromptConversationLockReadsDoNotRepeatSchemaDDL(t *testing.T) {
	probe := &promptLockSQLProbe{}
	db := newPromptLockProbeDB(t, probe)
	if err := db.ensurePromptConversationLocksTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	initialDDL := probe.execs.Load()
	if initialDDL != 5 {
		t.Fatalf("initialization SQL statements = %d, want 5", initialDDL)
	}
	const readers = 64
	var wg sync.WaitGroup
	for range readers {
		wg.Go(func() {
			if _, err := db.GetActivePromptConversationLockWithTTL(t.Context(), strings.Repeat("a", 64), time.Hour); !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("missing lock lookup: %v", err)
			}
		})
	}
	wg.Wait()
	if n := probe.execs.Load() - initialDDL; n != 0 {
		t.Errorf("%d warmed lock lookups repeated %d DDL statements, want 0", readers, n)
	}
	if n := probe.queries.Load(); n != readers {
		t.Errorf("lock SELECT count = %d, want %d (no stale negative cache)", n, readers)
	}
}

func TestPromptConversationLockConcurrentInitializationRunsOnce(t *testing.T) {
	probe := &promptLockSQLProbe{}
	db := newPromptLockProbeDB(t, probe)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if err := db.ensurePromptConversationLocksTable(t.Context()); err != nil {
				t.Errorf("initialize: %v", err)
			}
		})
	}
	wg.Wait()
	if n := probe.execs.Load(); n != 5 {
		t.Fatalf("concurrent initialization SQL statements = %d, want 5", n)
	}
}

func TestPromptConversationLockSchemaRetriesFailedMigration(t *testing.T) {
	var failed atomic.Bool
	migrationErr := errors.New("temporary migration failure")
	probe := &promptLockSQLProbe{onExec: func(_ context.Context, query string) error {
		if strings.HasPrefix(query, "ALTER TABLE") && failed.CompareAndSwap(false, true) {
			return migrationErr
		}
		return nil
	}}
	db := newPromptLockProbeDB(t, probe)
	if err := db.ensurePromptConversationLocksTable(t.Context()); !errors.Is(err, migrationErr) {
		t.Fatalf("first initialization = %v, want migration failure", err)
	}
	if err := db.ensurePromptConversationLocksTable(t.Context()); err != nil {
		t.Fatalf("retry initialization: %v", err)
	}
	if err := db.ensurePromptConversationLocksTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := probe.execs.Load(); n != 10 {
		t.Fatalf("initialization and retry SQL statements = %d, want 10", n)
	}
}

func TestPromptConversationLockSchemaRetriesCanceledInitialization(t *testing.T) {
	probe := &promptLockSQLProbe{}
	db := newPromptLockProbeDB(t, probe)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := db.ensurePromptConversationLocksTable(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled initialization: %v", err)
	}
	if err := db.ensurePromptConversationLocksTable(t.Context()); err != nil {
		t.Fatalf("retry initialization: %v", err)
	}
	if n := probe.execs.Load(); n != 5 {
		t.Fatalf("successful retry SQL statements = %d, want 5", n)
	}
}

func TestPromptConversationLockReadDoesNotWaitForOtherDatabaseMigration(t *testing.T) {
	warmDB := newPromptLockProbeDB(t, &promptLockSQLProbe{})
	if err := warmDB.ensurePromptConversationLocksTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseMigration := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseMigration)
	coldDB := newPromptLockProbeDB(t, &promptLockSQLProbe{onExec: func(ctx context.Context, query string) error {
		if strings.HasPrefix(query, "CREATE TABLE") {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	initialized := make(chan error, 1)
	go func() { initialized <- coldDB.ensurePromptConversationLocksTable(ctx) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("migration did not start")
	}
	read := make(chan error, 1)
	go func() {
		_, err := warmDB.GetActivePromptConversationLock(ctx, strings.Repeat("b", 64))
		read <- err
	}()
	select {
	case err := <-read:
		if !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("warm lookup: %v", err)
		}
	case <-time.After(time.Second):
		t.Error("warmed lock lookup queued behind another database's migration")
	}
	releaseMigration()
	if err := <-initialized; err != nil {
		t.Errorf("cold initialization: %v", err)
	}
}

func BenchmarkPromptConversationLockMissingParallel(b *testing.B) {
	probe := &promptLockSQLProbe{}
	db := newPromptLockProbeDB(b, probe)
	ctx := context.Background()
	if err := db.ensurePromptConversationLocksTable(ctx); err != nil {
		b.Fatal(err)
	}
	probe.execs.Store(0)
	key := strings.Repeat("c", 64)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := db.GetActivePromptConversationLock(ctx, key); !errors.Is(err, sql.ErrNoRows) {
				b.Error(err)
			}
		}
	})
	b.StopTimer()
	b.ReportMetric(float64(probe.execs.Load())/float64(b.N), "DDL/op")
	b.ReportMetric(float64(probe.queries.Load())/float64(b.N), "SELECT/op")
}

// Exercise the real file-backed SQLite driver with an indexed 10,000-lock
// table. This measures the lock-read stage only, excluding the upstream/model.
func BenchmarkPromptConversationLockSQLite(b *testing.B) {
	db, err := New("sqlite", filepath.Join(b.TempDir(), "lock-throughput.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	if err := db.ensurePromptConversationLocksTable(ctx); err != nil {
		b.Fatal(err)
	}
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO prompt_conversation_locks
		(lock_key, identity_kind, platform, newapi_user_id, session_fingerprint, session_hash, decision_id, reason_code, locked_at, created_at, updated_at)
		VALUES ($1,'codex_session','codex-local','apikey:101',$2,$1,$1,'upstream_cyber_policy',$3,$3,$3)`)
	if err != nil {
		b.Fatal(err)
	}
	defer stmt.Close()
	now := time.Now().UTC()
	const rows = 10000
	for i := range rows {
		key := fmt.Sprintf("%064x", i+1)
		if _, err := stmt.ExecContext(ctx, key, key[32:], now); err != nil {
			b.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	for _, locked := range []bool{false, true} {
		name, key := "missing", strings.Repeat("f", 64)
		if locked {
			name, key = "locked", fmt.Sprintf("%064x", rows/2)
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					item, err := db.GetActivePromptConversationLockWithTTL(ctx, key, 168*time.Hour)
					if locked {
						if err != nil || item == nil || item.LockKey != key {
							b.Errorf("active lookup: item=%v err=%v", item, err)
						}
					} else if !errors.Is(err, sql.ErrNoRows) {
						b.Errorf("missing lookup: %v", err)
					}
				}
			})
		})
	}
}
