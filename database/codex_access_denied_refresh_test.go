package database

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCodexAccessDeniedRefreshDurableHourlyClaim(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recovery.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	id, err := db.InsertAccountWithCredentials(t.Context(), "parent", map[string]interface{}{"access_token": "synthetic"}, "")
	require.NoError(t, err)
	now := time.Now().Truncate(time.Second)
	var winners, failures atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, _, err := db.ClaimCodexAccessDeniedRefresh(t.Context(), id, now)
			if err != nil {
				failures.Add(1)
			}
			if ok {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	require.Zero(t, failures.Load())
	require.EqualValues(t, 1, winners.Load())
	require.NoError(t, db.FinishCodexAccessDeniedRefresh(t.Context(), id, now.Add(time.Hour), false))
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	ok, next, err := db.ClaimCodexAccessDeniedRefresh(t.Context(), id, now.Add(3599*time.Second))
	require.NoError(t, err)
	require.False(t, ok)
	require.Equal(t, now.Add(time.Hour).Unix(), next.Unix())
	ok, _, err = db.ClaimCodexAccessDeniedRefresh(t.Context(), id, now.Add(time.Hour))
	require.NoError(t, err)
	require.True(t, ok)
	id2, err := db.InsertAccountWithCredentials(t.Context(), "other-parent", map[string]interface{}{}, "")
	require.NoError(t, err)
	ok, _, err = db.ClaimCodexAccessDeniedRefresh(t.Context(), id2, now)
	require.NoError(t, err)
	require.True(t, ok)
}
