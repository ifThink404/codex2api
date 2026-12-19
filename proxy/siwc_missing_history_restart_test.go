package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCMissingHistoryRestartsWithoutChangingAccount(t *testing.T) {
	for _, mode := range []string{"http", "ws", "auto"} {
		for _, empty := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/empty=%t", mode, empty), func(t *testing.T) {
				e, account, mock := siwcTestRuntime(t)
				account.SIWCTransport = mode
				input := `[{"type":"compaction","encrypted_content":"unavailable-summary"},{"role":"user","content":"Calculate 7+8; KEEP_CURRENT_TASK"}]`
				if empty {
					input = `[]`
				}
				body := []byte(`{"model":"gpt-6-astra","stream":true,"previous_response_id":"resp_missing","input":` + input + `}`)
				original := string(body)
				ctx := ensureTransportTrace(t.Context())
				response, err := e.execute(ctx, account, body, "proxy-a", t.Name(), "session-a")
				if empty {
					require.Error(t, err)
					require.Nil(t, response)
					require.Empty(t, mock.snapshot())
					return
				}
				require.NoError(t, err)
				output, err := io.ReadAll(response.Body)
				require.NoError(t, err)
				require.NoError(t, response.Body.Close())
				require.Contains(t, string(output), "response.completed")
				require.Equal(t, original, string(body))
				require.Len(t, mock.snapshot(), 1, "no probe or failed generation before restarting")
				wire := string(mock.snapshot()[0].Body)
				require.NotContains(t, wire, "previous_response_id")
				require.NotContains(t, wire, "unavailable-summary")
				require.NotContains(t, wire, missingSessionHistoryNotice)
				require.Len(t, gjson.Get(wire, "input").Array(), 1)
				require.Contains(t, wire, "KEEP_CURRENT_TASK")
				diagnostic := snapshotUpstreamTrace(ctx).Transport.SIWC
				require.NotEmpty(t, diagnostic.HistoryRestart)
				require.Equal(t, "miss", diagnostic.HistoryLookup)
				require.False(t, diagnostic.HistoryRestored)
				require.False(t, diagnostic.AccountChanged)
				var next string
				require.NoError(t, ReadSSEStreamWithEvent(strings.NewReader(string(output)), func(_ string, event []byte) bool {
					if gjson.GetBytes(event, "type").String() == "response.completed" {
						next = gjson.GetBytes(event, "response.id").String()
					}
					return true
				}))
				require.NotEmpty(t, next)
				siwcTestCall(t, e, account, t.Name(), siwcTestBody(next, "next task"))
				require.Len(t, mock.snapshot(), 2)
				require.Equal(t, mock.snapshot()[0].Header.Get("Authorization"), mock.snapshot()[1].Header.Get("Authorization"))
			})
		}
	}
}

func TestSIWCCacheMissLiveRejectionRestartsOnce(t *testing.T) {
	e, account, mock := siwcTestRuntime(t)
	owner := t.Name()
	first := siwcTestCall(t, e, account, owner, siwcTestBody("", "first task"))
	respCache.mu.Lock()
	respCache.removeEntryLocked(respCache.store[responseCacheStoreKey(siwcHistoryOwner(owner), first)], responseCacheRemovalByteEviction)
	respCache.mu.Unlock()
	mock.rejectPrevious.Store(true)
	ctx := ensureTransportTrace(t.Context())
	response, err := e.execute(ctx, account, []byte(siwcTestBody(first, "current task")), "proxy-a", owner, "session-a")
	require.NoError(t, err)
	output, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Contains(t, string(output), "response.completed")
	require.NotContains(t, string(output), "previous_response_not_found")
	seen := mock.snapshot()
	require.Len(t, seen, 3, "one live continuation attempt and at most one restart")
	require.Equal(t, first, gjson.GetBytes(seen[1].Body, "previous_response_id").String())
	require.False(t, gjson.GetBytes(seen[2].Body, "previous_response_id").Exists())
	require.Contains(t, string(seen[2].Body), "current task")
	require.NotContains(t, string(seen[2].Body), missingSessionHistoryNotice)
	require.Equal(t, "live_previous_rejected_cache_miss", snapshotUpstreamTrace(ctx).Transport.SIWC.HistoryRestart)
}

func TestSIWCMissingHistoryDoesNotBypassStrictModeOrAuth(t *testing.T) {
	body := []byte(siwcTestBody("resp_missing", "current task"))
	input, err := siwcInputItems(body)
	require.NoError(t, err)
	ctx := context.WithValue(t.Context(), sessionOutboundEpochContextKey{}, &sessionOutboundEpoch{record: database.SessionContinuityRecord{PreserveRestartInput: true}})
	_, _, _, err = rebuildSIWCMissingHistory(ctx, body, input, siwcContextUnavailable())
	require.Error(t, err)
	for _, code := range []string{"invalid_api_key", "subscription_sharing_usage_limit_exceeded", "invalid_compaction_state"} {
		cause := &Error{Code: code, HTTPStatus: 403}
		_, _, _, err := rebuildSIWCMissingHistory(t.Context(), body, input, cause)
		require.Same(t, cause, err)
	}
	// Raw business JSON is not scanned as encrypted protocol history.
	input = []json.RawMessage{json.RawMessage(`{"type":"function_call","call_id":"c","name":"work","arguments":"{}"}`), json.RawMessage(`{"type":"function_call_output","call_id":"c","output":"{\"encrypted_content\":\"keep-business-data\"}"}`)}
	out, _, _, err := rebuildSIWCMissingHistory(t.Context(), body, input, siwcContextUnavailable())
	require.NoError(t, err)
	require.Contains(t, string(out), "keep-business-data")
}
