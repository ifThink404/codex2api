package proxy

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/codex2api/cache"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type replayAliasTestBackend struct {
	*recordingResponseContextBackend
}

func (b *replayAliasTestBackend) GetResponseContextBounded(_ context.Context, key string, _ int64) (cache.ResponseContextReadResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.getCalls++
	items := b.writes[key]
	if len(items) == 0 {
		return cache.ResponseContextReadResult{Status: cache.ResponseContextReadMiss}, nil
	}
	return cache.ResponseContextReadResult{Status: cache.ResponseContextReadFound, Items: cloneResponseContextItems(items)}, nil
}

func TestResponsesWSReplaySourceKeepsPublicIDAfterLocalLoss(t *testing.T) {
	cfg := defaultResponseCacheConfig()
	resetResponseCacheStateForTest(cfg)
	backend := &replayAliasTestBackend{newRecordingResponseContextBackend(true)}
	t.Cleanup(func() {
		SetResponseContextCache(nil)
		require.NoError(t, backend.Close())
		resetResponseCacheStateForTest(defaultResponseCacheConfig())
	})
	backend.writes[responseCacheStoreKey("owner", "public-id")] = []json.RawMessage{
		json.RawMessage(`{"role":"user","content":"original question"}`),
		json.RawMessage(`{"type":"function_call","call_id":"c1","name":"lookup","arguments":"{}"}`),
	}
	SetResponseContextCache(backend)
	source := newResponsesWSReplaySource([]byte(`{"previous_response_id":"public-id","input":[{"type":"function_call_output","call_id":"c1","output":"result"}]}`), "owner")
	require.Nil(t, source.previous)
	outbound := []byte(`{"model":"gpt-5.5","previous_response_id":"upstream-real-id","input":[{"type":"function_call_output","call_id":"c1","output":"result"}]}`)
	for range 2 {
		recovered, lost, err := degradeResponsesWSContinuationWithSource(outbound, "owner", source)
		require.Nil(t, err)
		require.False(t, lost)
		require.Contains(t, string(recovered), "original question")
		require.Contains(t, string(recovered), "lookup")
		require.Contains(t, string(recovered), "result")
		require.False(t, gjson.GetBytes(recovered, "previous_response_id").Exists())
	}
	_, reads := backend.counts()
	require.Equal(t, 1, reads)
	stats := GetResponseCacheStats()
	require.EqualValues(t, 1, stats.RemoteHits)
	require.EqualValues(t, 1, stats.SnapshotRemoteHits)
	require.Zero(t, stats.SnapshotMisses)
}

func TestResponsesWSReplaySourceOwnerAndSnapshotAccounting(t *testing.T) {
	resetResponseCacheStateForTest(defaultResponseCacheConfig())
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	setResponseCache("owner", "id", []json.RawMessage{json.RawMessage(`{"role":"user","content":"private context"}`)})
	body := []byte(`{"previous_response_id":"id","input":[{"role":"user","content":"next"}]}`)
	source := newResponsesWSReplaySource(body, "owner")
	require.NotEmpty(t, source.Input())
	require.NotEmpty(t, source.Input())
	stats := GetResponseCacheStats()
	require.EqualValues(t, 1, stats.SnapshotLocalHits)
	require.Zero(t, stats.Hits, "snapshot reuse is distinct from client recovery")
	wrong, _, err := degradeResponsesWSContinuationWithSource(body, "other", source)
	require.NotNil(t, err)
	require.Nil(t, wrong)
	right, _, err := degradeResponsesWSContinuationWithSource(body, "owner", source)
	require.Nil(t, err)
	require.Contains(t, string(right), "private context")
	require.EqualValues(t, 1, GetResponseCacheStats().LocalHits)
	prepared := newResponsesWSReplaySourceFromInput(`[{"role":"user","content":"already recovered"}]`)
	out, _, err := degradeResponsesWSContinuationWithSource(body, "owner", prepared)
	require.Nil(t, err)
	require.Contains(t, string(out), "already recovered")
	require.EqualValues(t, 1, GetResponseCacheStats().LocalHits)
}
