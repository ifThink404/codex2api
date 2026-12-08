package database

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLateAccountStateWritesCannotReviveDeletedAccount(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "deleted.db"))
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	for _, write := range []struct {
		name  string
		apply func(int64) error
	}{
		{"clear_error", func(id int64) error { return db.ClearError(ctx, id) }},
		{"set_error", func(id int64) error { return db.SetError(ctx, id, "late refresh error") }},
		{"batch_set_error", func(id int64) error { return db.BatchSetError(ctx, []int64{id}, "late refresh error") }},
	} {
		t.Run(write.name, func(t *testing.T) {
			id, err := db.InsertAccount(ctx, "deleted@example.test", "rt", "")
			require.NoError(t, err)
			require.NoError(t, db.SoftDeleteAccount(ctx, id))
			require.NoError(t, write.apply(id))
			row, err := db.GetAccountByIDIncludingDeleted(ctx, id)
			require.NoError(t, err)
			require.Equal(t, "deleted", row.Status)
		})
	}
}

func TestStartupRepairsPreviouslyRevivedDeletedAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restart.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	ctx := context.Background()
	id, err := db.InsertAccount(ctx, "deleted@example.test", "rt", "")
	require.NoError(t, err)
	require.NoError(t, db.SoftDeleteAccount(ctx, id))
	_, err = db.conn.ExecContext(ctx, `UPDATE accounts SET status='active' WHERE id=$1`, id)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	rows, err := db.ListActive(ctx)
	require.NoError(t, err)
	require.Empty(t, rows)
	row, err := db.GetAccountByIDIncludingDeleted(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "deleted", row.Status)
	// The normal, explicit restore remains supported.
	require.NoError(t, db.RestoreAccount(ctx, id))
	_, err = db.GetAccountByID(ctx, id)
	require.NoError(t, err)
}
