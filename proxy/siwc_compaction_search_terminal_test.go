package proxy

import (
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSWCompactionSearchTerminalAlias(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, operation := range []string{"compact", "hosted_search"} {
			t.Run(mode+"/"+operation, func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				a.SIWCTransport = mode
				m.output = json.RawMessage(siwcTestCompactOutput)
				payload := swMaintenancePayload
				if operation == "hosted_search" {
					m.output = json.RawMessage(siwcSearchTestOutput)
					payload = `{"model":"gpt-6-astra","stream":true,"tools":[{"type":"web_search"}],"tool_choice":"required","input":[{"role":"user","content":"query"}]}`
				}
				m.transformEvent = func(event []byte) []byte {
					if responseEventType(event) == "response.completed" {
						event, _ = sjson.SetBytes(event, "type", "response.done")
					}
					return event
				}
				// Repeat on the same WS lease to catch a reader left in-flight.
				for i := 0; i < 2; i++ {
					ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
					defer cancel()
					ctx = context.WithValue(ctx, siwcBindingKey{}, &siwcRequestBinding{nativeSearchResponses: true, owner: t.Name(), executor: e})
					resp, err := e.execute(ctx, a, []byte(payload), "proxy-a", t.Name(), "session-a")
					require.NoError(t, err)
					data, err := io.ReadAll(resp.Body)
					require.NoError(t, resp.Body.Close())
					require.NoError(t, err, string(data))
					require.Contains(t, string(data), `"type":"response.completed"`)
					require.NotContains(t, string(data), `"type":"response.done"`)
					require.Contains(t, string(data), `"output_tokens":3`)
					if operation == "compact" {
						require.Contains(t, string(data), "native-checkpoint")
					} else {
						require.Contains(t, string(data), "web_search_call")
					}
				}
				require.Len(t, m.snapshot(), 2)
				if mode == "ws" {
					require.EqualValues(t, 1, m.handshakes.Load())
				}
			})
		}
	}
}

func TestSWStandaloneSearchTerminalAlias(t *testing.T) {
	h, _, a, m := siwcTestHandler(t)
	a.SIWCTransport = "http"
	m.output = json.RawMessage(siwcSearchTestOutput)
	m.transformEvent = func(event []byte) []byte {
		if responseEventType(event) == "response.completed" {
			event, _ = sjson.SetBytes(event, "type", "response.done")
		}
		return event
	}
	c, w := siwcSearchTestContext(siwcSearchTestBody)
	h.CodexAlphaSearchHandler(c)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, "https://openai.com/", gjson.GetBytes(w.Body.Bytes(), "results.0.url").Str)
	require.Len(t, m.snapshot(), 1)
	require.Zero(t, a.ActiveRequests)
}

func TestSWSearchInvalidTerminalDoesNotCommit(t *testing.T) {
	require.False(t, (siwcRequestAdaptation{}).compactOrSearch(t.Context()))
	require.False(t, swAlternateTerminal("response.completed"))
	for _, tc := range []struct {
		name, kind, body, want string
	}{
		{"failed", "response.done", `{"status":"failed","error":{"code":"provider_failure","message":"failure"}}`, "response.failed"},
		{"error_over_success", "response.done", `{"status":"completed","error":{"code":"provider_failure"}}`, "response.failed"},
		{"incomplete", "response.done", `{"status":"incomplete","incomplete_details":{"reason":"max_messages"}}`, "response.incomplete"},
		{"details_over_success", "response.done", `{"status":"completed","incomplete_details":{"reason":"max_output_tokens"}}`, "response.incomplete"},
		{"canceled", "response.canceled", `{"status":"completed"}`, "response.failed"},
		{"cancelled", "response.cancelled", `{"status":"completed"}`, "response.failed"},
		{"canceled_status", "response.done", `{"status":"canceled"}`, "response.failed"},
		{"stale_status", "response.done", `{"status":"in_progress"}`, "response.failed"},
		{"ambiguous", "response.done", `{"status":"completed","status":"failed"}`, "response.failed"},
		{"missing", "response.done", `null`, "response.failed"},
		{"truncated", "response.done", `{"status":"completed"`, "response.failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"type":"` + tc.kind + `","response":` + tc.body + `}`)
			terminal := swAlternateTerminalData(tc.kind, raw)
			require.True(t, gjson.ValidBytes(terminal))
			require.Equal(t, tc.want, responseEventType(terminal))
			p := newSIWCCompactionProjection(context.WithValue(t.Context(), siwcCompactionRequestKey{}, true))
			_, emit, err := p.project([]byte(`{"type":"response.output_item.done","output_index":0,"item":` + siwcTestCompactItem + `}`))
			require.NoError(t, err)
			require.False(t, emit)
			out, _, err := p.project(terminal)
			if tc.want == "response.incomplete" {
				require.True(t, TransportReplayBlocked(err))
			}
			require.Empty(t, p.prefix)
			require.NotContains(t, string(out), "native-checkpoint")
			require.NotContains(t, string(out), "response.completed")
		})
	}
}
