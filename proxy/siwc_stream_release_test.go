package proxy

import (
	"context"
	"encoding/json"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Pause the producer's final cleanup after the terminal frame is consumed.
// Closing the public response must join that cleanup before another request
// can mistake a completed heuristic conversation for a concurrent caller.
func TestSIWCWebsocketCloseJoinsLeaseRelease(t *testing.T) {
	for _, consumeTerminal := range []bool{true, false} {
		name := "cancel_undrained"
		if consumeTerminal {
			name = "completed"
		}
		t.Run(name, func(t *testing.T) {
			e, account, mock := siwcTestRuntime(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, siwcBindingKey{}, &siwcRequestBinding{transportScopeKind: "heuristic"})
			credential, _, err := e.credentials(ctx, account, "")
			require.NoError(t, err)
			connection, release, err := e.acquire(ctx, account, credential, t.Name(), "same-conversation", "gpt-6-astra", "proxy-a", "")
			require.NoError(t, err)
			defer release()
			entered, proceed := make(chan struct{}), make(chan struct{})
			var releaseOnce, proceedOnce sync.Once
			unblock := func() { proceedOnce.Do(func() { close(proceed) }) }
			defer unblock()
			blockedRelease := func() {
				releaseOnce.Do(func() {
					close(entered)
					select {
					case <-proceed:
					case <-ctx.Done():
					}
					release()
				})
			}
			body := []byte(`{"type":"response.create","model":"gpt-6-astra","input":[{"role":"user","content":"hello"}]}`)
			input := []json.RawMessage{json.RawMessage(`{"role":"user","content":"hello"}`)}
			client, err := e.client("proxy-a")
			require.NoError(t, err)
			resp, fallback, err := e.startWS(ctx, account, credential, client, connection, blockedRelease, body, func() []byte { return body }, input, nil, "proxy-a", siwcContinuationDiagnostic{}, false)
			require.NoError(t, err)
			require.False(t, fallback)
			if consumeTerminal {
				require.NoError(t, ReadSSEStreamWithEvent(resp.Body, func(_ string, event []byte) bool {
					return gjson.GetBytes(event, "type").String() != "response.completed"
				}))
			}
			closed := make(chan error, 1)
			go func() { closed <- resp.Body.Close() }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("producer did not reach lease cleanup")
			}
			select {
			case err := <-closed:
				t.Fatalf("body close returned before lease cleanup: %v", err)
			case <-time.After(20 * time.Millisecond):
			}
			unblock()
			select {
			case err := <-closed:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal("body close did not finish after lease release")
			}
			e.mu.Lock()
			active := connection.active
			e.mu.Unlock()
			require.Zero(t, active)
			if consumeTerminal {
				next, err := e.execute(ctx, account, body, "proxy-a", t.Name(), "same-conversation")
				require.NoError(t, err)
				_, err = io.Copy(io.Discard, next.Body)
				require.NoError(t, err)
				require.NoError(t, next.Body.Close())
				seen := mock.snapshot()
				require.Len(t, seen, 2)
				require.Equal(t, seen[0].Connection, seen[1].Connection)
			}
		})
	}
}
