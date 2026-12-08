package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func gatewayContinuationCall(t *testing.T, h *Handler, endpoint string, input []json.RawMessage, previous string) (*httptest.ResponseRecorder, []byte) {
	t.Helper()
	request := map[string]any{"model": "gpt-6-astra", "stream": false, "input": input,
		"tools": json.RawMessage(siwcStableFlatTools), "tool_choice": "auto"}
	if previous != "" {
		request["previous_response_id"] = previous
	}
	body, err := json.Marshal(request)
	require.NoError(t, err)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(string(body)))
	c.Request.Header.Set("Session-Id", t.Name())
	if endpoint == "/v1/responses/compact" {
		h.ResponsesCompact(c)
	} else {
		h.Responses(c)
	}
	return w, w.Body.Bytes()
}

func gatewayContinuationInput(text string) json.RawMessage {
	raw, _ := json.Marshal(map[string]string{"role": "user", "content": text})
	return raw
}

func TestGatewayCompactionMultiTurnContinuationMatrix(t *testing.T) {
	for _, initial := range []string{"http", "ws", "auto"} {
		for _, replay := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/replay=%t", initial, replay), func(t *testing.T) {
				h, e, a, m := siwcTestHandler(t)
				a.SIWCTransport = initial
				m.output = json.RawMessage(siwcTestCompactOutput)
				w, compact := gatewayContinuationCall(t, h, "/v1/responses/compact", []json.RawMessage{gatewayContinuationInput("old-history")}, "")
				require.Equal(t, 200, w.Code, string(compact))
				checkpoint := json.RawMessage(gjson.GetBytes(compact, "output.0").Raw)
				previous := gjson.GetBytes(compact, "id").String()
				history := []json.RawMessage{checkpoint}
				m.mu.Lock()
				m.output = nil
				m.mu.Unlock()
				for turn, mode := range []string{initial, "ws", "http", "auto", "http"} {
					a.SIWCTransport = mode
					user := gatewayContinuationInput(fmt.Sprintf("continuation-%d", turn))
					history = append(history, user)
					input := []json.RawMessage{user}
					if replay {
						input = history
					}
					w, result := gatewayContinuationCall(t, h, "/v1/responses", input, previous)
					require.Equal(t, 200, w.Code, string(result))
					require.Equal(t, "completed", gjson.GetBytes(result, "status").String(), string(result))
					previous = gjson.GetBytes(result, "id").String()
					require.NotEmpty(t, previous)
					for _, item := range gjson.GetBytes(result, "output").Array() {
						history = append(history, json.RawMessage(item.Raw))
					}
					cached := getSIWCHistory(t.Context(), responseCacheOwner(7), previous)
					require.Equal(t, responseCacheLookupHit, cached.Kind)
					all, _ := json.Marshal(cached.Items)
					require.Equal(t, 1, strings.Count(string(all), "final-summary"), "checkpoint must not be duplicated")
					for n := 0; n <= turn; n++ {
						require.Equal(t, 1, strings.Count(string(all), fmt.Sprintf("continuation-%d", n)), "turn must not be lost or duplicated")
					}
					require.NotContains(t, string(all), "old-history")
					require.Zero(t, a.ActiveRequests)
				}
				require.Len(t, m.snapshot(), 6, "one upstream request per turn; no retry loop")
				e.close()
			})
		}
	}
}

func TestGatewayCompactionCheckpointOverridesExpiredPreviousID(t *testing.T) {
	h, _, a, m := siwcTestHandler(t)
	a.SIWCTransport = "http"
	m.output = json.RawMessage(siwcTestCompactOutput)
	w, compact := gatewayContinuationCall(t, h, "/v1/responses/compact", []json.RawMessage{gatewayContinuationInput("old-history")}, "")
	require.Equal(t, 200, w.Code, string(compact))
	id := gjson.GetBytes(compact, "id").String()
	checkpoint := json.RawMessage(gjson.GetBytes(compact, "output.0").Raw)
	respCache.mu.Lock()
	if entry := respCache.store[responseCacheStoreKey(siwcHistoryOwner(responseCacheOwner(7)), id)]; entry != nil {
		respCache.removeEntryLocked(entry, responseCacheRemovalByteEviction)
	}
	respCache.mu.Unlock()
	m.mu.Lock()
	m.output = nil
	m.mu.Unlock()
	w, result := gatewayContinuationCall(t, h, "/v1/responses", []json.RawMessage{checkpoint, gatewayContinuationInput("continue from checkpoint")}, id)
	require.Equal(t, 200, w.Code, string(result))
	require.Equal(t, "completed", gjson.GetBytes(result, "status").String())
	require.Len(t, m.snapshot(), 2)
	require.Contains(t, string(m.snapshot()[1].Body), "final-summary")
}

func TestGatewayCompactionContinuationBoundaryDoesNotChangeOtherRequests(t *testing.T) {
	h, _, _, _ := siwcTestHandler(t)
	state, err := h.db.SealGatewayCompactionSummary(responseCacheOwner(7), "checkpoint")
	require.NoError(t, err)
	for _, tc := range []struct {
		name, input string
		changed     bool
	}{
		{"ordinary", `[{"role":"user","content":"continue"}]`, false},
		{"native_opaque", `[{"type":"compaction","encrypted_content":"native-opaque"}]`, false},
		{"nested_tool_data", `[{"type":"function_call_output","call_id":"c","output":{"type":"compaction","encrypted_content":` + fmt.Sprintf("%q", state) + `}}]`, false},
		{"authenticated", `[{"type":"compaction","encrypted_content":` + fmt.Sprintf("%q", state) + `},{"role":"user","content":"latest turn stays"}]`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(`{"previous_response_id":"resp_prior","input":` + tc.input + `}`)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Set(contextAPIKeyID, int64(7))
			c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(string(body)))
			cacheRequestCompactionMeta(c, requestBodyCompactionMeta(body))
			out, err := h.restoreGatewayCompaction(c, body)
			require.Nil(t, err)
			if tc.changed {
				require.False(t, gjson.GetBytes(out, "previous_response_id").Exists())
				require.Contains(t, string(out), "latest turn stays")
			} else {
				require.Equal(t, body, out)
			}
		})
	}
}

func TestGatewayCompactionToolRoundTripAfterTransportChange(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			h, _, a, m := siwcTestHandler(t)
			a.SIWCTransport = mode
			m.output = json.RawMessage(siwcTestCompactOutput)
			w, compact := gatewayContinuationCall(t, h, "/v1/responses/compact", []json.RawMessage{gatewayContinuationInput("old-history")}, "")
			require.Equal(t, 200, w.Code, string(compact))
			m.mu.Lock()
			m.output = json.RawMessage(`[{"type":"function_call","id":"fc_1","call_id":"call_after_compact","name":"lookup","arguments":"{}"}]`)
			m.mu.Unlock()
			w, called := gatewayContinuationCall(t, h, "/v1/responses", []json.RawMessage{gatewayContinuationInput("use lookup")}, gjson.GetBytes(compact, "id").String())
			require.Equal(t, 200, w.Code, string(called))
			id := gjson.GetBytes(called, "id").String()
			callID := gjson.GetBytes(called, "output.0.call_id").String()
			require.NotEmpty(t, callID)
			if mode == "ws" {
				a.SIWCTransport = "http"
			} else {
				a.SIWCTransport = "ws"
			}
			m.mu.Lock()
			m.output = nil
			m.mu.Unlock()
			tool, _ := json.Marshal(map[string]string{"type": "function_call_output", "call_id": callID, "output": "TOOL-CEDAR-935"})
			w, result := gatewayContinuationCall(t, h, "/v1/responses", []json.RawMessage{tool}, id)
			require.Equal(t, 200, w.Code, string(result))
			require.Equal(t, "completed", gjson.GetBytes(result, "status").String())
			wire := m.snapshot()[2].Body
			require.Contains(t, string(wire), "final-summary")
			require.Contains(t, string(wire), "TOOL-CEDAR-935")
			var calls, outputs int
			gjson.GetBytes(wire, "input").ForEach(func(_, item gjson.Result) bool {
				switch item.Get("type").String() {
				case "function_call":
					calls++
					require.Equal(t, callID, item.Get("call_id").String())
				case "function_call_output":
					outputs++
					require.Equal(t, callID, item.Get("call_id").String())
				}
				return true
			})
			require.Equal(t, 1, calls)
			require.Equal(t, 1, outputs)
			require.Len(t, m.snapshot(), 3)
		})
	}
}
