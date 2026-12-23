package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestScopedHintBoundedStorageAndTTL(t *testing.T) {
	var e siwcExecutor
	var first [32]byte
	b := &siwcRequestBinding{owner: "key:1", transportScopeKind: "thread", transportSession: "thread"}
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
	r := &siwcHTTPRoute{Key: "root", Strict: true, SessionID: "sdk", PromptKeyV1: strings.Repeat("1", 64), implicitPrompt: true}
	ctx = context.WithValue(ctx, siwcHTTPRouteKey{}, r)
	scope, ok := siwcCheckpointScope(ctx, r)
	require.True(t, ok)
	input := []json.RawMessage{json.RawMessage(`"previous"`), json.RawMessage(`{"type":"function_call","call_id":"call","arguments":"one"}`)}
	facts := &siwcHistoryRequestFacts{implicitPrompt: true}
	e.replayHints.put(scope, &swReplayPrompt{digest: replayFingerprint(input, 1, nil), inputs: 1, count: len(input), key: r.PromptKeyV1, expires: time.Now().Add(-time.Second)})
	require.False(t, e.prepareReplayPrompt(ctx, append(input, json.RawMessage(`"more"`)), 128, facts))
	require.Nil(t, e.replayHints.lookup(scope).Load())
	for i := range 270 {
		id := sha256.Sum256([]byte(fmt.Sprint(i)))
		if i == 0 {
			first = id
		}
		e.replayHints.put(id, &swReplayPrompt{inputs: i})
	}
	require.Nil(t, e.replayHints.lookup(first))
	require.Len(t, e.replayHints.slots, 256)
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			for j := range 512 {
				id := sha256.Sum256([]byte(fmt.Sprint((i + j) % 384)))
				e.replayHints.put(id, &swReplayPrompt{key: fmt.Sprintf("%x", id)})
				slot := e.replayHints.lookup(id)
				if slot != nil {
					if v := slot.Load(); v != nil && v.key != fmt.Sprintf("%x", id) {
						t.Error("scope reused under pressure")
						return
					}
				}
			}
		})
	}
	wg.Wait()
	require.Len(t, e.replayHints.slots, 256)
}

func TestScopedHintLimitsAndToolIntegrity(t *testing.T) {
	initial := json.RawMessage(`{"type":"message","role":"user","content":"task"}`)
	good := json.RawMessage(`{"type":"function_call","id":"out","status":"completed","call_id":"call01","arguments":"one"}`)
	more := json.RawMessage(`"more"`)
	items := []json.RawMessage{initial, good}
	proof := replayFingerprint(items, 1, nil)
	for _, tc := range []struct {
		tail string
		ok   bool
	}{
		{`{"type":"function_call","call_id":"call01","arguments":"one"}`, true},
		{`{"type":"function_call","call_id":"call99","arguments":"one"}`, false},
		{`{"type":"function_call","call_id":"call01","arguments":"two"}`, false},
		{`{"type":"function_call","call_id":"call01","arguments":"one","status":"incomplete"}`, false},
		{`{"type":"function_call","call_id":"call01","arguments":"one","arguments":"two"}`, false},
	} {
		tail := json.RawMessage(tc.tail)
		require.Equal(t, tc.ok, proof == replayFingerprint([]json.RawMessage{initial, tail}, 1, nil))
	}
	var e siwcExecutor
	b := &siwcRequestBinding{owner: "key:1", transportScopeKind: "thread", transportSession: "thread"}
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
	r := &siwcHTTPRoute{Key: "root", SessionID: "one", Strict: true, implicitPrompt: true}
	ctx = context.WithValue(ctx, siwcHTTPRouteKey{}, r)
	scope, ok := siwcCheckpointScope(ctx, r)
	require.True(t, ok)
	save := func() {
		e.replayHints.put(scope, &swReplayPrompt{digest: proof, inputs: 1, count: 2, key: strings.Repeat("d", 64), expires: time.Now().Add(time.Minute)})
	}
	save()
	next := []json.RawMessage{initial, good, more}
	huge := json.RawMessage(`{"type":"message","role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,` + strings.Repeat("YQ==", replayProofBytes/4) + `"}]}`)
	f := &siwcHistoryRequestFacts{implicitPrompt: true}
	require.False(t, e.prepareReplayPrompt(ctx, append(next, huge), len(huge), f))
	require.False(t, r.inheritPrompt)
	require.Empty(t, siwcChatTextPrefix([]json.RawMessage{huge}))
	save()
	require.False(t, e.prepareReplayPrompt(ctx, append(next, make([]json.RawMessage, replayProofItems)...), 1024, f))
	require.False(t, r.inheritPrompt)
	save()
	require.True(t, e.prepareReplayPrompt(ctx, next, 256, f))
	require.True(t, r.inheritPrompt)
}
