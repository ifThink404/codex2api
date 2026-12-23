package proxy

import (
	"context"
	"encoding/json"
	"fmt"

	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const siwcTestCompactItem = `{"type":"compaction","id":"cmp_official","encrypted_content":"native-checkpoint","extension":9007199254740993}`
const siwcTestCompactOutput = "[" + siwcTestCompactItem + "]"

func siwcCompactionTestCodec(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "compaction.db"))
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}
func TestSIWCCompactionProjectionDrainsWithoutExposingInference(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, account, mock := siwcTestRuntime(t)
			account.SIWCTransport = mode
			mock.emptyTerminalOutput.Store(true)
			mock.output = json.RawMessage(siwcTestCompactOutput)
			resp, err := e.execute(context.Background(), account, []byte(`{"model":"gpt-6-astra","input":[{"role":"user","content":"history"},{"type":"compaction_trigger"}]}`), "proxy-a", t.Name(), "session-a")
			require.NoError(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NotContains(t, string(body), "must_not_execute")
			require.NotContains(t, string(body), "hidden acknowledgement")
			require.NotContains(t, string(body), "response.output_text.delta")
			var id string
			indexes := []int{}
			lastSequence := int64(-1)
			err = ReadSSEStreamWithEvent(strings.NewReader(string(body)), func(_ string, event []byte) bool {
				sequence := gjson.GetBytes(event, "sequence_number")
				require.True(t, sequence.Exists())
				require.Greater(t, sequence.Int(), lastSequence)
				lastSequence = sequence.Int()
				if gjson.GetBytes(event, "type").String() == "response.output_item.done" {
					indexes = append(indexes, int(gjson.GetBytes(event, "output_index").Int()))
					require.True(t, sameHistoryItem([]byte(siwcTestCompactItem), []byte(gjson.GetBytes(event, "item").Raw)))
				}
				if gjson.GetBytes(event, "type").String() == "response.completed" {
					id = gjson.GetBytes(event, "response.id").String()
					require.Len(t, gjson.GetBytes(event, "response.output").Array(), 1)
					require.True(t, sameHistoryItem([]byte(siwcTestCompactItem), []byte(gjson.GetBytes(event, "response.output.0").Raw)))
					require.EqualValues(t, 3, gjson.GetBytes(event, "response.usage.output_tokens").Int())
				}
				return true
			})
			require.NoError(t, err)
			require.Equal(t, []int{0}, indexes, "remote compaction v2 requires exactly one OutputItemDone compaction")
			require.NotEmpty(t, id)
			cached := getResponseCacheForReplay(siwcHistoryOwner(t.Name()), id)
			require.Equal(t, responseCacheLookupHit, cached.Kind)
			require.Len(t, cached.Items, 2)
			require.Equal(t, "native-checkpoint", gjson.GetBytes(cached.Items[1], "encrypted_content").Str)
			mock.mu.Lock()
			mock.output = nil
			mock.mu.Unlock()
			siwcTestCall(t, e, account, t.Name(), siwcTestBody(id, "continue"))
			seen := mock.snapshot()
			require.Len(t, seen, 2)
			require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists(), "projected output cannot reuse unprojected live state")
			require.Contains(t, string(seen[1].Body), "native-checkpoint")
			require.NotContains(t, string(seen[1].Body), "must_not_execute")
			if mode == "ws" {
				require.Equal(t, seen[0].Connection, seen[1].Connection)
			}
		})
	}
}

func TestSIWCCompactionProjectionWaitsForSuccessfulTerminal(t *testing.T) {
	for _, terminal := range []string{"response.completed", "response.failed", "response.incomplete"} {
		t.Run(terminal, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), siwcCompactionRequestKey{}, true)

			projection := newSIWCCompactionProjection(ctx)
			for index, item := range []string{siwcTestCompactItem} {
				_, emit, err := projection.project([]byte(fmt.Sprintf(`{"type":"response.output_item.done","output_index":%d,"item":%s}`, index, item)))
				require.NoError(t, err)
				require.False(t, emit, "no preliminary done event may reach the client")
				require.Empty(t, projection.prefix)
			}
			data := []byte(`{"type":"` + terminal + `","response":{"id":"r","status":"completed","output":[],"usage":{"total_tokens":9007199254740993}}}`)
			if terminal != "response.completed" {
				data, _ = sjson.SetBytes(data, "response.error.message", "original failure")
			}

			out, emit, err := projection.project(data)
			if terminal == "response.incomplete" {
				require.ErrorIs(t, err, errSIWCCompactionMissing)
				require.False(t, emit)
				require.Empty(t, projection.prefix)
				return
			}
			require.NoError(t, err)
			require.True(t, emit)
			if terminal == "response.completed" {
				require.Equal(t, "9007199254740993", gjson.GetBytes(out, "response.usage.total_tokens").Raw)
				require.Len(t, gjson.GetBytes(out, "response.output").Array(), 1)
				require.True(t, sameHistoryItem([]byte(siwcTestCompactItem), []byte(gjson.GetBytes(out, "response.output.0").Raw)))
				require.Len(t, projection.prefix, 2)
				require.Equal(t, "response.output_item.done", gjson.GetBytes(projection.prefix[1], "type").String())
			} else {
				require.Empty(t, projection.prefix)
				require.False(t, gjson.GetBytes(out, "response.usage").Exists())
				require.Equal(t, "original failure", gjson.GetBytes(out, "response.error.message").String())
				require.Empty(t, gjson.GetBytes(out, "response.output").Array())
			}
		})
	}
}

func TestSIWCCompactionWithoutGatewayKey(t *testing.T) {
	projection := newSIWCCompactionProjection(context.WithValue(t.Context(), siwcCompactionRequestKey{}, true))
	out, emit, err := projection.project([]byte(`{"type":"response.completed","response":{"id":"r","status":"completed","output":` + siwcTestCompactOutput + `}}`))
	require.NoError(t, err)
	require.True(t, emit)
	require.True(t, sameHistoryItem([]byte(siwcTestCompactItem), []byte(gjson.GetBytes(out, "response.output.0").Raw)))
}

func TestSIWCCompactionWebSocketClientReceivesOneDone(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			h, _, account, upstream := siwcTestHandler(t)
			account.SIWCTransport = mode
			upstream.output = json.RawMessage(siwcTestCompactOutput)
			router := gin.New()
			router.GET("/v1/responses", func(c *gin.Context) {
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				h.ResponsesWebSocket(c)
			})
			server := httptest.NewServer(router)
			defer server.Close()
			conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
			require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"gpt-6-astra","input":[{"role":"user","content":"history"},{"type":"compaction_trigger"}]}`)))
			doneCount := 0
			var checkpoint string
			for {
				_, event, err := conn.ReadMessage()
				require.NoError(t, err)
				kind := gjson.GetBytes(event, "type").String()
				require.NotEqual(t, "error", kind, string(event))
				require.NotEqual(t, "response.failed", kind, string(event))
				if kind == "response.output_item.done" {
					doneCount++
					checkpoint = gjson.GetBytes(event, "item.encrypted_content").String()
					require.True(t, sameHistoryItem([]byte(siwcTestCompactItem), []byte(gjson.GetBytes(event, "item").Raw)))
				}
				if kind == "response.completed" {
					require.Len(t, gjson.GetBytes(event, "response.output").Array(), 1)
					break
				}
			}
			require.Equal(t, 1, doneCount, "match the client's actual OutputItemDone count")
			require.Len(t, upstream.snapshot(), 1, "no extra compaction request")
			upstream.mu.Lock()
			upstream.output = nil
			upstream.mu.Unlock()
			for _, state := range []string{"c2c:v1:corrupt", checkpoint} {
				previous := ""
				if state != checkpoint {
					previous = "resp_expired_before_checkpoint"
				}
				require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf(`{"type":"response.create","model":"gpt-6-astra","previous_response_id":%q,"input":[{"type":"compaction","encrypted_content":%q},{"role":"user","content":"continue"}]}`, previous, state))))
				for {
					_, event, err := conn.ReadMessage()
					require.NoError(t, err)
					kind := gjson.GetBytes(event, "type").String()
					if state != checkpoint {
						require.Equal(t, "invalid_compaction_state", gjson.GetBytes(event, "error.code").String())
						break
					}
					require.NotEqual(t, "error", kind, string(event))
					require.NotEqual(t, "response.failed", kind, string(event))
					if kind == "response.completed" {
						break
					}
				}
			}
			require.Len(t, upstream.snapshot(), 2)
			require.Contains(t, string(upstream.snapshot()[1].Body), "native-checkpoint")
			require.Contains(t, string(upstream.snapshot()[1].Body), checkpoint)

		})
	}
}

func TestSIWCCompactionControlsLeaveOrdinaryRequestsAlone(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","input":[{"role":"user","content":"hello"}],"context_management":[{"type":"compaction","compact_threshold":120000}],"text":{"format":{"type":"text"}},"tool_choice":"auto"}`)
	for _, websocket := range []bool{false, true} {
		out, _, err := prepareSIWCRequest(body, websocket)
		require.NoError(t, err)
		for _, path := range []string{"context_management", "text", "tool_choice"} {
			require.JSONEq(t, gjson.GetBytes(body, path).Raw, gjson.GetBytes(out, path).Raw)
		}
		var input []json.RawMessage
		_ = json.Unmarshal([]byte(gjson.GetBytes(body, "input").Raw), &input)
		input = append(input, json.RawMessage(`{"type":"function_call_output","call_id":"c","output":{"type":"compaction_trigger","amount":9007199254740993123}}`), json.RawMessage(`{"type":"compaction_trigger"}`))
		triggered, _ := sjson.SetBytes(body, "input", input)
		triggered, _ = sjson.SetBytes(triggered, "generate", false)
		out, diag, err := prepareSIWCRequest(triggered, websocket)
		require.NoError(t, err)
		require.Equal(t, "explicit_trigger", diag.CompactionMode)
		require.False(t, gjson.GetBytes(out, "generate").Exists())
		require.JSONEq(t, string(input[1]), gjson.GetBytes(out, "input.1").Raw)
		requireSWExplicitTrigger(t, out)
		require.JSONEq(t, gjson.GetBytes(body, "text").Raw, gjson.GetBytes(out, "text").Raw)
	}
	projection := newSIWCCompactionProjection(context.Background())
	require.Nil(t, projection)
	data := []byte(`{"type":"response.output_text.delta","delta":"ordinary model content"}`)
	out, emit, err := projection.project(data)
	require.NoError(t, err)
	require.True(t, emit)
	require.Equal(t, data, out)
}

func TestSIWCCompactionBoundaryKeepsSummariesAndBusinessData(t *testing.T) {
	allowed := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"compaction","encrypted_content":"opaque-summary"},{"role":"user","content":"compaction_trigger"},{"type":"function_call_output","call_id":"call-1","output":{"type":"compaction_trigger"}}],"client_metadata":{"request_kind":"compaction"}}`)
	for _, websocket := range []bool{false, true} {
		out, _, err := prepareSIWCRequest(allowed, websocket)
		require.NoError(t, err)
		require.JSONEq(t, gjson.GetBytes(allowed, "input").Raw, gjson.GetBytes(out, "input").Raw)
		for _, trigger := range []string{"compaction_trigger", " COMPACTION_TRIGGER "} {
			last, err := json.Marshal(map[string]string{"type": trigger, "id": "trigger-kept"})
			require.NoError(t, err)
			body := []byte(fmt.Sprintf(`{"model":"gpt-6.1-sol","tools":[{"type":"function","name":"step","parameters":{"type":"object"}}],"input":[{"type":"compaction_trigger"},{"role":"user","content":"history"},%s,{"type":"configuration_update","reasoning":{"effort":"low"}},{"role":"user","content":"tail"}]}`, last))
			out, _, err := prepareSIWCRequest(body, websocket)
			require.NoError(t, err)
			items := gjson.GetBytes(out, "input").Array()
			require.Len(t, items, 4)
			require.Equal(t, "additional_tools", items[0].Get("type").String())
			require.Equal(t, "history", items[1].Get("content").String())
			require.Equal(t, "tail", items[2].Get("content").String())
			requireSWExplicitTrigger(t, out)
		}
	}
}

func TestSIWCCompactionAcrossPublicEndpointsAndContinuation(t *testing.T) {
	for _, mode := range []string{"http", "ws", "auto"} {
		for _, tc := range []struct {
			endpoint string
			stream   bool
		}{
			{"/v1/responses", false},
			{"/v1/responses", true},
			{"/v1/responses/compact", false},
		} {
			t.Run(fmt.Sprintf("%s/%s/stream=%t", mode, tc.endpoint, tc.stream), func(t *testing.T) {
				h, _, account, upstream := siwcTestHandler(t)
				account.Models = []string{"gpt-6.1-sol"}
				account.SIWCTransport = mode
				account.AccessToken = "mock-native-token"
				on := true
				account.CodexNative = &on
				nativeCalls := 0
				installClaudeBoundaryTransport(t, account, func(r *http.Request) (*http.Response, error) {
					nativeCalls++
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"output":[]}`)), Request: r}, nil
				})
				upstream.output = json.RawMessage(siwcTestCompactOutput)
				upstream.emptyTerminalOutput.Store(true)
				upstream.transformEvent = func(event []byte) []byte {
					if gjson.GetBytes(event, "response.model").Exists() {
						event, _ = sjson.SetBytes(event, "response.model", "gpt-6.1-sol")
					}
					return event
				}
				call := func(endpoint, body string) *httptest.ResponseRecorder {
					recorder := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(recorder)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
					c.Request.Header.Set("Session-Id", "compact-session")
					if strings.HasSuffix(endpoint, "/compact") {
						h.ResponsesCompact(c)
					} else {
						h.Responses(c)
					}
					return recorder
				}
				body := fmt.Sprintf(`{"model":"gpt-6.1-sol","stream":%t,"input":[{"role":"user","content":"history"},{"type":"compaction_trigger"}]}`, tc.stream)
				if strings.HasSuffix(tc.endpoint, "/compact") {
					body = `{"model":"gpt-6.1-sol","input":[{"role":"user","content":"history"}]}`
				}
				result := call(tc.endpoint, body)
				require.Equal(t, http.StatusOK, result.Code, result.Body.String())
				response := result.Body.Bytes()
				if tc.stream {
					var failure []byte
					var err error
					response, failure, err = collectCompactResponsesSSE(result.Body)
					require.NoError(t, err)
					require.Empty(t, failure)
				} else {
					require.Equal(t, "response.compaction", gjson.GetBytes(response, "object").String())
				}
				require.True(t, sameHistoryItem([]byte(siwcTestCompactItem), []byte(gjson.GetBytes(response, "output.0").Raw)))
				require.NotContains(t, string(response), "private-account")
				require.EqualValues(t, 20, gjson.GetBytes(response, "usage.input_tokens").Int())
				id := gjson.GetBytes(response, "id").String()
				require.NotEmpty(t, id)
				seen := upstream.snapshot()
				require.Len(t, seen, 1)
				require.Equal(t, "gpt-6.1-sol", gjson.GetBytes(seen[0].Body, "model").String())
				requireSWExplicitTrigger(t, seen[0].Body)
				require.Zero(t, nativeCalls)
				require.Zero(t, account.ActiveRequests)
				upstream.mu.Lock()
				upstream.output = nil
				upstream.mu.Unlock()
				next := call("/v1/responses", fmt.Sprintf(`{"model":"gpt-6.1-sol","stream":true,"previous_response_id":%q,"input":[{"role":"user","content":"continue"}]}`, id))
				require.Equal(t, http.StatusOK, next.Code, next.Body.String())
				require.Contains(t, next.Body.String(), "response.completed")
				seen = upstream.snapshot()
				require.Len(t, seen, 2)
				require.NotContains(t, string(seen[1].Body), "compaction_trigger")
				require.Equal(t, "native-checkpoint", gjson.GetBytes(seen[1].Body, "input.0.encrypted_content").Str)
				require.Len(t, gjson.GetBytes(seen[1].Body, "input").Array(), 2)
				require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists())
				if mode != "http" {
					require.Equal(t, seen[0].Connection, seen[1].Connection)
				}

				t.Logf("status=%d compaction_preserved=true upstream_calls=%d native_calls=%d continuation_completed=true", result.Code, len(seen), nativeCalls)
			})
		}
	}
}

func TestSIWCCompactionRestoresHTTPHistoryAfterLiveOnlyDelta(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	owner := t.Name()
	first := siwcTestCall(t, e, a, owner, siwcTestBody("", "old history"))
	respCache.mu.Lock()
	respCache.removeEntryLocked(respCache.store[responseCacheStoreKey(siwcHistoryOwner(owner), first)], responseCacheRemovalByteEviction)
	respCache.mu.Unlock()
	m.mu.Lock()
	m.output = json.RawMessage(siwcTestCompactOutput)
	m.mu.Unlock()
	compact := siwcTestCall(t, e, a, owner, fmt.Sprintf(`{"model":"gpt-6-astra","previous_response_id":%q,"input":[{"type":"compaction_trigger"}]}`, first))
	require.Equal(t, first, gjson.GetBytes(m.snapshot()[1].Body, "previous_response_id").String())
	cached := getResponseCacheForReplay(siwcHistoryOwner(owner), compact)
	require.Equal(t, responseCacheLookupHit, cached.Kind)
	require.Len(t, cached.Items, 2, "metadata plus complete compacted history")
	a.SIWCTransport = "http"
	m.mu.Lock()
	m.output = nil
	m.mu.Unlock()
	siwcTestCall(t, e, a, owner, siwcTestBody(compact, "continue"))
	last := m.snapshot()[2]
	require.Equal(t, "http", last.Transport)
	require.Equal(t, "native-checkpoint", gjson.GetBytes(last.Body, "input.0.encrypted_content").Str)
	require.Len(t, gjson.GetBytes(last.Body, "input").Array(), 2)
	require.NotContains(t, string(last.Body), "old history")
	require.NotContains(t, string(last.Body), "compaction_trigger")
}

func TestSIWCCompactionCredentialChangeRestartsWithoutOldSummary(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	m.output = json.RawMessage(`[{"type":"compaction","encrypted_content":"native-opaque-state"}]`)
	id := siwcTestCall(t, e, a, t.Name(), `{"model":"gpt-6-astra","input":[{"role":"user","content":"old history"}]}`)
	a.DBID++ // The test credential provider derives its registration from this ID.
	resp, err := e.execute(context.Background(), a, []byte(siwcTestBody(id, "continue")), "proxy-a", t.Name(), "session-a")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	seen := m.snapshot()
	require.Len(t, seen, 2)
	require.NotContains(t, string(seen[1].Body), "native-opaque-state")
	require.NotContains(t, string(seen[1].Body), "previous_response_id")
	require.Contains(t, string(seen[1].Body), "continue")
	require.NotContains(t, string(seen[1].Body), "unavailable encrypted history has been omitted")
}

func TestSIWCCompactionCannotSucceedWithARefusal(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			m.output = json.RawMessage(`[{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"cannot summarize"}]}]`)
			a.SIWCTransport = mode
			resp, err := e.execute(context.Background(), a, []byte(`{"model":"gpt-6-astra","input":[{"role":"user","content":"history"},{"type":"compaction_trigger"}]}`), "", t.Name(), "session")
			require.NoError(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			var failure *Error
			require.ErrorAs(t, err, &failure)
			require.Equal(t, "siwc_compaction_missing", failure.Code)
			require.NotContains(t, string(body), "response.completed")
			require.Len(t, m.snapshot(), 1)
			require.NotEqual(t, responseCacheLookupHit, getResponseCacheForReplay(siwcHistoryOwner(t.Name()), "resp_siwc_1").Kind)
		})
	}
}

func TestSIWCCompactionResendsToolsOnNextWSTurn(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	m.output = json.RawMessage(siwcTestCompactOutput)
	body := `{"model":"gpt-6-astra","tools":[{"type":"function","name":"step","parameters":{"type":"object"}}],"input":[{"role":"user","content":"history"},{"type":"compaction_trigger"}]}`
	id := siwcTestCall(t, e, a, t.Name(), body)
	m.mu.Lock()
	m.output = nil
	m.mu.Unlock()
	var err error
	next, err := sjson.SetRaw(body, "input", `[{"role":"user","content":"continue"}]`)
	require.NoError(t, err)
	next, err = sjson.Set(next, "previous_response_id", id)
	require.NoError(t, err)
	siwcTestCall(t, e, a, t.Name(), next)
	seen := m.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, seen[0].Connection, seen[1].Connection)
	require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists())
	require.Equal(t, "additional_tools", gjson.GetBytes(seen[1].Body, "input.0.type").String())
	require.Equal(t, "step", gjson.GetBytes(seen[1].Body, "input.0.tools.0.name").String())
}

func TestSIWCCompactionDoesNotAcceptIncompleteOrTruncatedStreams(t *testing.T) {
	for name, event := range map[string]string{
		"incomplete": `{"type":"response.incomplete","response":{"status":"incomplete","output":[{"type":"compaction","encrypted_content":"opaque-summary"}],"incomplete_details":{"reason":"max_output_tokens"}}}`,
		"truncated":  `{"type":"response.created","response":{"status":"in_progress"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("data: " + event + "\n\n"))}
			result, err := aggregateSIWCResponse(resp, true)
			require.Error(t, err)
			require.Nil(t, result)
		})
	}
}

func TestSIWCCompactionPreservesUpstreamFailure(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = mode
			m.transformEvent = func(event []byte) []byte {
				if gjson.GetBytes(event, "type").String() == "response.completed" {
					return []byte(`{"type":"response.failed","response":{"id":"resp_siwc_1","status":"failed","error":{"type":"invalid_request_error","code":"invalid_value","message":"Compaction was rejected"}}}`)
				}
				return event
			}
			ctx := context.WithValue(context.Background(), siwcBindingKey{}, &siwcRequestBinding{executor: e, owner: t.Name(), session: "session"})
			resp, err := executeSIWCCompactRequest(ctx, a, []byte(`{"model":"gpt-6-astra","input":[]}`), "")
			require.NoError(t, err)
			defer resp.Body.Close()
			require.GreaterOrEqual(t, resp.StatusCode, 400)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, "invalid_value", gjson.GetBytes(body, "error.code").String())
			require.NotEqual(t, responseCacheLookupHit, getResponseCacheForReplay(siwcHistoryOwner(t.Name()), "resp_siwc_1").Kind)
		})
	}
}

func TestSIWCCompactionEvidenceMatchesReplacementHistory(t *testing.T) {
	input := []json.RawMessage{json.RawMessage(`{"role":"user","content":"old"}`), json.RawMessage(`{"type":"compaction_trigger"}`)}
	event := []byte(`{"type":"response.completed","response":{"id":"resp_compact","output":[{"type":"message","role":"assistant","content":[]},{"type":"compaction","encrypted_content":"summary"},{"type":"configuration_update","reasoning":{"effort":"low"}}]}}`)
	_, history, err := siwcCompletedHistory(t.Context(), input, event)
	require.NoError(t, err)
	require.Len(t, history, 2)
	evidence := siwcCompletedEvidence(input, event, 20)
	require.Len(t, evidence, 2)
	for i, item := range history {
		require.Equal(t, siwcFingerprintItem(item, i), evidence[i])
	}
	// Invalid compaction cannot discard preceding user history.
	event, err = sjson.SetBytes(event, "response.output.1.encrypted_content", "")
	require.NoError(t, err)
	_, history, err = siwcCompletedHistory(t.Context(), input[:1], event)
	require.NoError(t, err)
	require.Len(t, history, 4)
}

func TestSWLargeCompactionDelivery(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, early := range []bool{true, false} {
			for _, size := range []int{64, pendingFirstTokenFlushBytes/2 + 1, pendingFirstTokenFlushBytes + 1} {
				t.Run(fmt.Sprintf("%s/early=%t/bytes=%d", mode, early, size), func(t *testing.T) {
					h, _, account, upstream := siwcTestHandler(t)
					previous := CurrentRuntimeSettings()
					t.Cleanup(func() { ApplyRuntimeSettings(previous) })
					settings := previous
					settings.CodexEarlySSEPassthrough = early
					ApplyRuntimeSettings(settings)
					account.SIWCTransport = mode
					h.store.SetMaxRetries(0)
					expected := strings.Repeat("x", size)
					output, err := sjson.Set(siwcTestCompactOutput, "0.encrypted_content", expected)
					require.NoError(t, err)
					upstream.output = json.RawMessage(output)
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-6-astra","stream":true,"input":[{"role":"user","content":"history"},{"type":"compaction_trigger"}]}`))
					h.Responses(c)
					require.Equal(t, 200, w.Code)
					var lifecycle []string
					err = ReadSSEStreamWithEvent(w.Body, func(_ string, frame []byte) bool {
						k := gjson.GetBytes(frame, "type").Str
						switch k {
						case "response.output_item.added", "response.output_item.done":
							require.True(t, sameHistoryItem([]byte(gjson.Get(output, "0").Raw), []byte(gjson.GetBytes(frame, "item").Raw)))
						case "response.completed":
							require.True(t, sameHistoryItem([]byte(gjson.Get(output, "0").Raw), []byte(gjson.GetBytes(frame, "response.output.0").Raw)))
						default:
							return true
						}
						lifecycle = append(lifecycle, k)
						return true
					})
					require.NoError(t, err)
					require.Equal(t, []string{"response.output_item.added", "response.output_item.done", "response.completed"}, lifecycle)
					require.Len(t, upstream.snapshot(), 1)
					requireSWExplicitTrigger(t, upstream.snapshot()[0].Body)
				})
			}
		}
	}
}

func TestSWCompactionResultDiagnostics(t *testing.T) {
	const ack = `{"id":"ack","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"{}"}]}`
	item := siwcTestCompactItem
	wrong := strings.Replace(item, "native-checkpoint", "other", 1)
	output := func(s string) string {
		return `{"type":"response.completed","response":{"status":"completed","output":[` + s + `]}}`
	}
	done := func(i int, s string) string {
		return fmt.Sprintf(`{"type":"response.output_item.done","output_index":%d,"item":%s}`, i, s)
	}
	for _, tc := range []struct {
		name           string
		events         []string
		reason         string
		done, terminal int
	}{
		{"stream only", []string{done(0, item), output("")}, "", 1, 0},
		{"terminal only", []string{output(item)}, "", 0, 1},
		{"both", []string{done(0, item), output(item)}, "", 1, 1},
		{"ack only in both", []string{done(0, ack), output(ack)}, "no_checkpoint", 0, 0},
		{"ack only in stream", []string{done(0, ack), output("")}, "no_checkpoint", 0, 0},
		{"checkpoint and ack in stream", []string{done(0, item), done(1, ack), output("")}, "unexpected_output", 1, 0},
		{"none", []string{output("")}, "no_checkpoint", 0, 0},
		{"missing cipher", []string{output(`{"type":"compaction"}`)}, "missing_encrypted_content", 0, 1},
		{"conflict", []string{done(0, item), output(wrong)}, "conflicting_output_index", 1, 1},
		{"missing slots", []string{done(0, item), done(2, `{"type":"reasoning"}`), output("")}, "output_index_gap", 1, 0},
		{"trailing output", []string{output(item + `,{"type":"function_call"}`)}, "unexpected_output", 0, 1},
		{"malformed terminal", []string{`{"type":"response.completed","response":{"status":"completed"}}`}, "invalid_terminal_output", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newSIWCCompactionProjection(context.WithValue(t.Context(), siwcCompactionRequestKey{}, true))
			var err error
			for _, s := range tc.events {
				_, _, err = p.project([]byte(s))
			}
			if tc.reason == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.Empty(t, p.prefix)
			}
			require.Equal(t, compactionResultDiagnostic{Reason: tc.reason, DoneCheckpoints: tc.done, TerminalCheckpoints: tc.terminal}, p.diagnostic)
		})
	}
}

func TestSWClientCompactionErrors(t *testing.T) {
	for _, client := range []string{"json", "compact", "sse", "ws"} {
		for _, fault := range []string{"missing", "rejected", "incomplete"} {
			t.Run(client+"/"+fault, func(t *testing.T) {
				h, _, a, mock := siwcTestHandler(t)
				h.store.SetMaxRetries(0)
				if fault == "missing" || fault == "incomplete" {
					h.store.SetMaxRetries(2)
				}
				a.SIWCTransport = "http"
				if fault == "incomplete" {
					swIncompleteMock(mock, "max_output_tokens")
				}
				if fault == "rejected" {
					mock.transformEvent = func(event []byte) []byte {
						if gjson.GetBytes(event, "type").Str == "response.completed" {
							return []byte(`{"type":"response.failed","response":{"status":"failed","id":"resp_failure","error":{"code":"invalid_encrypted_content","type":"invalid_request_error","message":"SIwC could not verify a checkpoint at https://private.example/abc using Bearer syntheticcredential123456","details":{"refresh_token":"private-refresh-fixture"}}}}`)
						}
						return event
					}
				}
				payload := `{"model":"gpt-6-astra","input":[{"type":"compaction_trigger"},{"role":"user","content":"test"}],"stream":` + strconv.FormatBool(client == "sse" || client == "ws") + `}`
				setup := func(c *gin.Context) {
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				}
				var body []byte
				var headers http.Header
				if client == "ws" {
					router := gin.New()
					router.GET("/v1/responses", func(c *gin.Context) { setup(c); h.ResponsesWebSocket(c) })
					server := httptest.NewServer(router)
					defer server.Close()
					conn, handshake, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
					require.NoError(t, err)
					defer conn.Close()
					headers = handshake.Header
					require.NoError(t, conn.SetReadDeadline(time.Now().Add(8*time.Second)))
					frame, err := sjson.Set(payload, "type", "response.create")
					require.NoError(t, err)
					require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(frame)))
					for {
						_, f, err := conn.ReadMessage()
						require.NoError(t, err)
						k := gjson.GetBytes(f, "type").Str
						require.NotEqual(t, "response.completed", k)
						require.NotEqual(t, "response.incomplete", k)
						require.False(t, gjson.GetBytes(f, "response.usage").Exists())
						if k == "error" || k == "response.failed" || k == "response.error" {
							body = f
							break
						}
					}
				} else {
					path := "/v1/responses"
					if client == "compact" {
						path += "/compact"
						payload = `{"model":"gpt-6-astra","input":[{"role":"user","content":"test"}]}`
					}
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					setup(c)
					c.Request = httptest.NewRequest("POST", path, strings.NewReader(payload))
					if client == "compact" {
						h.ResponsesCompact(c)
					} else {
						h.Responses(c)
					}
					headers = w.Result().Header
					if w.Code >= 400 {
						body = w.Body.Bytes()
					} else {
						require.Equal(t, "sse", client)
						require.NoError(t, ReadSSEStreamWithEvent(w.Body, func(_ string, f []byte) bool {
							require.False(t, gjson.GetBytes(f, "response.usage").Exists())
							require.NotEqual(t, "response.incomplete", gjson.GetBytes(f, "type").Str)
							switch gjson.GetBytes(f, "type").Str {
							case "error", "response.failed", "response.error":
								body = append([]byte(nil), f...)
							}
							return true
						}))
					}
				}
				require.NotEmpty(t, body)
				public := strings.ToLower(string(body) + fmt.Sprint(headers))
				for _, marker := range []string{"siwc", "swic", "private.example", "syntheticcredential123456", "private-refresh-fixture", "finish_compaction_", "267222", "8188", "response.incomplete", "native-checkpoint"} {
					require.NotContains(t, public, marker)
				}
				if fault == "rejected" {
					require.Contains(t, string(body), "invalid_encrypted_content")
				}
				require.Len(t, mock.snapshot(), 1)
			})
		}
	}
}
