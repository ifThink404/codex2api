package database

import (
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAntiDistillationSettingsPersistence(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer db.Close()

	enabled, raw, err := db.GetAntiDistillationSettings(t.Context())
	require.NoError(t, err)
	require.False(t, enabled)
	require.Empty(t, raw)

	wantCfg := `{"enabled":true,"mode":"block","block_threshold":70}`
	require.NoError(t, db.UpdateAntiDistillationSettings(t.Context(), true, wantCfg))

	enabled, raw, err = db.GetAntiDistillationSettings(t.Context())
	require.NoError(t, err)
	require.True(t, enabled)
	require.Equal(t, wantCfg, raw)

	require.NoError(t, db.UpdateAntiDistillationSettings(t.Context(), false, wantCfg))
	enabled, _, err = db.GetAntiDistillationSettings(t.Context())
	require.NoError(t, err)
	require.False(t, enabled)
}

func TestMutateAntiDistillationSettingsConcurrentConnections(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "concurrent.db")
	dbA, err := New("sqlite", dbPath)
	require.NoError(t, err)
	defer dbA.Close()
	dbB, err := New("sqlite", dbPath)
	require.NoError(t, err)
	defer dbB.Close()

	require.NoError(t, dbA.UpdateAntiDistillationSettings(t.Context(), true, `{"enabled":true,"mode":"block","block_threshold":70}`))

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		errs <- dbA.MutateAntiDistillationSettings(t.Context(), func(enabled bool, raw string) (bool, string, error) {
			m := map[string]any{}
			if err := json.Unmarshal([]byte(raw), &m); err != nil {
				return false, "", err
			}
			m["mode"] = "monitor"
			b, err := json.Marshal(m)
			return enabled, string(b), err
		})
	}()
	go func() {
		defer wg.Done()
		errs <- dbB.MutateAntiDistillationSettings(t.Context(), func(enabled bool, raw string) (bool, string, error) {
			m := map[string]any{}
			if err := json.Unmarshal([]byte(raw), &m); err != nil {
				return false, "", err
			}
			m["block_threshold"] = 88
			b, err := json.Marshal(m)
			return enabled, string(b), err
		})
	}()
	wg.Wait()
	close(errs)
	for e := range errs {
		require.NoError(t, e)
	}

	enabled, raw, err := dbA.GetAntiDistillationSettings(t.Context())
	require.NoError(t, err)
	require.True(t, enabled)
	got := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(raw), &got))
	require.Equal(t, "monitor", got["mode"])
	require.EqualValues(t, 88, got["block_threshold"])
}
