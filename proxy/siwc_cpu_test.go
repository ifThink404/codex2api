package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCRequestViewsPreserveOpaquePayloadAndBorrowedHistory(t *testing.T) {
	payload := `{ "id":9007199254740993123, "session_id":"business-session", "text":"<>&\u2028 \\\"quoted\\\"", "nested":[ {"type":"compaction_trigger"} ] }`
	item := json.RawMessage(`{"type":"function_call_output","call_id":"call_1","output":` + payload + `}`)
	for _, ws := range []bool{false, true} {
		raw := []byte(`{"model":"gpt-6.1-sol","input":[` + string(item) + `],"store":true}`)
		original := bytes.Clone(raw)
		history := []json.RawMessage{bytes.Clone(item)}
		out, diag, err := prepareSIWCRequest(raw, ws, history)
		require.NoError(t, err)
		require.True(t, json.Valid(out))
		require.Equal(t, payload, gjson.GetBytes(out, "input.0.output").Raw)
		require.Empty(t, diag.CompactionMode)
		require.Equal(t, original, raw)
		require.Equal(t, item, history[0])
	}
}

func TestSIWCReplayViewsKeepCanonicalPrefixBytes(t *testing.T) {
	for _, source := range []string{
		` {"role":"user","id":"old","content":"<>&\u2028","type":"message"} `,
		`{"type":"function_call_output","call_id":"call_1","output":{"n":1e200,"id":9007199254740993123},"metadata":{"turn":"private"}}`,
		`{"type":"message","role":"system","\u0072ole":"developer","content":[{"type":"input_text","text":"a\\\"b"}]}`,
	} {
		original := []byte(source)
		var envelope map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(original, &envelope))
		delete(envelope, "id")
		delete(envelope, "metadata")
		canonical, err := json.Marshal(envelope)
		require.NoError(t, err)
		items, err := siwcReplayItems([]json.RawMessage{original})
		require.NoError(t, err)
		require.Equal(t, canonical, []byte(items[0]), "prefix hashes must remain compatible with existing connections and caches")
		require.Equal(t, source, string(original))
	}
}

func TestSIWCRequestViewsRejectMalformedContainers(t *testing.T) {
	for _, source := range []string{``, `null`, `[]`, `{"model":"gpt-6.1-sol","input":[`, `{"model":"gpt-6.1-sol"} {}`, `{"model":"gpt-6.1-sol","input":[42]}`, `{"model":"gpt-6.1-sol","input":{}}`} {
		_, _, err := prepareSIWCRequest([]byte(source), true)
		require.Error(t, err, source)
	}
}

func TestResponseAffinityCleanupDoesNotRescanOnEveryCompletion(t *testing.T) {
	responseAffinityLocal.Lock()
	previous, previousCleanup := responseAffinityLocal.entries, responseAffinityLocal.nextCleanup
	responseAffinityLocal.entries = make(map[string]responseAccountAffinity)
	now := time.Now()
	for i := range 4096 {
		responseAffinityLocal.entries[fmt.Sprint(i)] = responseAccountAffinity{AccountID: 1, Owner: "cpu-test", ExpiresAt: now.Add(time.Hour)}
	}
	responseAffinityLocal.nextCleanup = time.Time{}
	responseAffinityLocal.Unlock()
	t.Cleanup(func() {
		responseAffinityLocal.Lock()
		responseAffinityLocal.entries, responseAffinityLocal.nextCleanup = previous, previousCleanup
		responseAffinityLocal.Unlock()
	})
	var h *Handler
	h.recordResponseAccountAffinity("cpu-test", "resp_1", 1, "session", "model", "siwc")
	responseAffinityLocal.Lock()
	next := responseAffinityLocal.nextCleanup
	expiredKey := responseAffinityKey("cpu-test", "expired")
	responseAffinityLocal.entries[expiredKey] = responseAccountAffinity{AccountID: 1, Owner: "cpu-test", ExpiresAt: now.Add(-time.Second)}
	responseAffinityLocal.Unlock()
	h.recordResponseAccountAffinity("cpu-test", "resp_2", 1, "session", "model", "siwc")
	responseAffinityLocal.RLock()
	_, retained := responseAffinityLocal.entries[expiredKey]
	after := responseAffinityLocal.nextCleanup
	responseAffinityLocal.RUnlock()
	require.Equal(t, next, after)
	require.True(t, retained, "insertion must not trigger a second full-map scan")
	_, found := lookupResponseAccountAffinity(context.Background(), nil, "cpu-test", "expired")
	require.False(t, found, "expiry is still enforced on every lookup")
	cleanupResponseAccountAffinityExpired(now.Add(2 * time.Hour))
	_, found = lookupResponseAccountAffinity(context.Background(), nil, "cpu-test", "resp_2")
	require.False(t, found)
}
