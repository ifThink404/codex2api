package proxy

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestSIWCPoolLimitHotReloadDrainsActiveConnections(t *testing.T) {
	previous := CurrentRuntimeSettings()
	e := newSIWCExecutor(nil)
	defer e.close()
	oldPool := siwcPerformanceRuntime.Swap(e)
	t.Cleanup(func() { siwcPerformanceRuntime.Store(oldPool); ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSMaxConnections = 4; return s })
	a := &auth.Account{DBID: 1}
	v := &auth.SIWCCredentials{ClientID: "test-client", Subject: "test-subject"}
	var conns []*siwcConnection
	var releases []func()
	for i := 0; i < 4; i++ {
		p, release, err := e.acquire(t.Context(), a, v, "owner", fmt.Sprint(i), "model", "", "")
		require.NoError(t, err)
		defer release()
		conns = append(conns, p)
		releases = append(releases, release)
	}
	releases[0]()
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSMaxConnections = 2; return s })
	require.Error(t, conns[0].lifetime.Err(), "the idle connection is reclaimed immediately")
	for _, p := range conns[1:] {
		require.NoError(t, p.lifetime.Err())
	}
	require.Equal(t, 3, e.performanceSnapshot().Connections, "active requests may temporarily exceed the lower target")
	require.Equal(t, 2, e.performanceSnapshot().ConnectionLimit)
	_, _, err := e.acquire(t.Context(), a, v, "owner", "overflow", "model", "", "")
	require.ErrorContains(t, err, "pool is busy")
	releases[1]()
	require.Error(t, conns[1].lifetime.Err())
	require.Equal(t, 2, e.performanceSnapshot().Connections)
	releases[2]()
	require.NoError(t, conns[2].lifetime.Err(), "once within the limit idle connections can be retained")
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSMaxConnections = 6; return s })
	for i := 0; i < 4; i++ {
		_, release, err := e.acquire(t.Context(), a, v, "owner", fmt.Sprintf("grown-%d", i), "model", "", "")
		require.NoError(t, err)
		defer release()
	}
	require.Equal(t, 6, e.performanceSnapshot().Connections)
	require.Equal(t, 6, e.performanceSnapshot().ConnectionLimit)
	require.NoError(t, conns[3].lifetime.Err())
}

func TestSIWCSpillBudgetHotReloadEvictsLRUWithoutPreallocation(t *testing.T) {
	previous := CurrentRuntimeSettings()
	siwcHistorySpill.clear()
	t.Cleanup(func() { siwcHistorySpill.clear(); ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCHistorySpillMaxMiB = 2; return s })
	config := defaultResponseCacheConfig()
	items := []json.RawMessage{json.RawMessage(`{"text":"` + strings.Repeat("x", 600<<10) + `"}`)}
	require.NoError(t, siwcHistorySpill.put("a", items, config))
	require.NoError(t, siwcHistorySpill.put("b", items, config))
	bFile := siwcHistorySpill.entries["b"].storage.file
	read, status := siwcHistorySpill.get("a", config)
	require.Equal(t, "hit", status)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCHistorySpillMaxMiB = 1; return s })
	_, status = siwcHistorySpill.get("b", config)
	require.Equal(t, "miss", status)
	require.Equal(t, items, read, "already-read history remains intact after shrinking")
	_, status = siwcHistorySpill.get("a", config)
	require.Equal(t, "hit", status)
	_, err := bFile.Stat()
	require.Error(t, err)
	_, err = os.Stat(bFile.Name())
	require.ErrorIs(t, err, os.ErrNotExist)
	stats := SIWCPerformanceSnapshot()
	require.EqualValues(t, 1<<20, stats.SpillLimitBytes)
	require.LessOrEqual(t, stats.SpillBytes, stats.SpillLimitBytes)
	for _, entry := range siwcHistorySpill.entries {
		require.Zero(t, entry.storage.memory.Len())
	}
	before := stats.SpillBytes
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCHistorySpillMaxMiB = 2048; return s })
	stats = SIWCPerformanceSnapshot()
	require.EqualValues(t, int64(2048)<<20, stats.SpillLimitBytes)
	require.Equal(t, before, stats.SpillBytes, "raising the budget must not allocate extra space")
	beforeRuntime := CurrentRuntimeSettings()
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSMaxConnections = 512; return s })
	require.Equal(t, beforeRuntime.SIWCHistorySpillMaxMiB, CurrentRuntimeSettings().SIWCHistorySpillMaxMiB)
}

func TestSIWCSpillBudgetConcurrentResizeReadWrite(t *testing.T) {
	config := defaultResponseCacheConfig()
	items := []json.RawMessage{json.RawMessage(`{"text":"history"}`)}
	size := responseContextLogicalBytes(items) + 16
	spool := &siwcHistorySpillCache{maxBytes: size * 3, maxEntries: 3}
	defer spool.clear()
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if err := spool.put(fmt.Sprint(i%3), items, config); err != nil {
				t.Error(err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			got, status := spool.get(fmt.Sprint(i%3), config)
			if status != "hit" && status != "miss" {
				t.Errorf("unexpected read status: %s", status)
			}
			if status == "hit" && (len(got) != 1 || string(got[0]) != string(items[0])) {
				t.Error("history corrupted during resizing")
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			spool.setMaxBytes(size * int64(1+i%3))
		}
	}()
	wg.Wait()
	require.LessOrEqual(t, spool.bytes, spool.maxBytes)
	require.LessOrEqual(t, len(spool.entries), spool.maxEntries)
}
