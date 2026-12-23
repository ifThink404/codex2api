package proxy

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSWCompactionRestoreSearchKeepsLiveOnlyPrefix(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "ws"
	m.output = []byte(siwcTestCompactOutput)
	owner := t.Name()
	id := siwcTestCall(t, e, a, owner, swMaintenancePayload)
	m.mu.Lock()
	m.output = nil
	m.mu.Unlock()
	textID := siwcTestCall(t, e, a, owner, siwcTestBody(id, "only on this connection"))
	respCache.mu.Lock()
	respCache.removeEntryLocked(respCache.store[responseCacheStoreKey(siwcHistoryOwner(owner), textID)], responseCacheRemovalByteEviction)
	respCache.mu.Unlock()
	next, err := sjson.SetRaw(siwcTestBody(textID, "continue"), "tools", `[{"type":"web_search","search_content_types":["text","image"]}]`)
	require.NoError(t, err)
	siwcTestCall(t, e, a, owner, next)
	seen := m.snapshot()
	require.Len(t, seen, 3)
	require.Equal(t, seen[1].Connection, seen[2].Connection)
	require.Equal(t, textID, gjson.GetBytes(seen[2].Body, "previous_response_id").Str)
	require.False(t, gjson.GetBytes(seen[2].Body, "generate").Exists())
}
