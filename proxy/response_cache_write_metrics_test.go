package proxy

import (
	"context"
	"encoding/json"
	"github.com/codex2api/internal/perfmon"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestResponseCacheWriteMetricsIncludeSynchronousHistoryAndBackgroundOnce(t *testing.T) {
	drainResponseCacheBackendWrites()
	resetResponseCacheStateForTest(defaultResponseCacheConfig())
	backend := newRecordingResponseContextBackend(true)
	SetResponseContextCache(backend)
	t.Cleanup(func() {
		drainResponseCacheBackendWrites()
		SetResponseContextCache(nil)
		require.NoError(t, backend.Close())
		resetResponseCacheStateForTest(defaultResponseCacheConfig())
	})
	items := []json.RawMessage{json.RawMessage(`{"role":"user","content":"payload"}`)}
	before := perfmon.Snapshot()[perfmon.SharedCacheWrite]
	diagnostic := setSIWCHistory(context.Background(), "siwc:owner", "sync", items)
	require.Equal(t, "written", diagnostic.Shared)
	setResponseCache("owner", "async", items)
	drainResponseCacheBackendWrites()
	after := perfmon.Snapshot()[perfmon.SharedCacheWrite]
	require.EqualValues(t, 2, after.Calls-before.Calls)
	require.EqualValues(t, 2*len(items[0]), after.InputBytes-before.InputBytes)
	require.Zero(t, after.Active)
	require.Zero(t, after.ActiveInputBytes)
}
