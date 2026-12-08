package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/codex2api/auth"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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

const siwcTestCompactOutput = `[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"final-summary"}]}]`

func siwcCompactionTestCodec(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "compaction.db"))
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}
func siwcCompactionTestRuntime(t *testing.T) (*siwcExecutor, *auth.Account, *siwcMock) {
	e, a, m := siwcTestRuntime(t)
	e.compactionCodec = siwcCompactionTestCodec(t)
	return e, a, m
}
func requireCompactionSummary(t *testing.T, codec gatewayCompactionCodec, owner, token, want string) {
	t.Helper()
	got, err := codec.OpenGatewayCompactionSummary(owner, token)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestSIWCCompactionProjectionDrainsWithoutExposingInference(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, account, mock := siwcCompactionTestRuntime(t)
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
					requireCompactionSummary(t, e.compactionCodec, t.Name(), gjson.GetBytes(event, "item.encrypted_content").String(), "final-summary")
				}
				if gjson.GetBytes(event, "type").String() == "response.completed" {
					id = gjson.GetBytes(event, "response.id").String()
					require.Len(t, gjson.GetBytes(event, "response.output").Array(), 1)
					requireCompactionSummary(t, e.compactionCodec, t.Name(), gjson.GetBytes(event, "response.output.0.encrypted_content").String(), "final-summary")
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
			require.Equal(t, responsesCompactionSummaryPrefix+"final-summary", gjson.GetBytes(cached.Items[1], "content.0.text").String())
			mock.mu.Lock()
			mock.output = nil
			mock.mu.Unlock()
			siwcTestCall(t, e, account, t.Name(), siwcTestBody(id, "continue"))
			seen := mock.snapshot()
			require.Len(t, seen, 2)
			require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists(), "projected output cannot reuse unprojected live state")
			require.Contains(t, string(seen[1].Body), "final-summary")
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
			ctx = context.WithValue(ctx, gatewayCompactionContextKey{}, gatewayCompactionContext{codec: siwcCompactionTestCodec(t), owner: t.Name()})
			projection := newSIWCCompactionProjection(ctx)
			for _, item := range []string{`{"type":"compaction","encrypted_content":"early"}`, `{"type":"compaction","encrypted_content":"final"}`} {
				_, emit, err := projection.project([]byte(`{"type":"response.output_item.done","item":` + item + `}`))
				require.NoError(t, err)
				require.False(t, emit, "no preliminary done event may reach the client")
				require.Empty(t, projection.prefix)
			}
			data := []byte(`{"type":"` + terminal + `","response":{"id":"r","status":"completed","output":` + siwcTestCompactOutput + `,"usage":{"total_tokens":9007199254740993}}}`)
			if terminal != "response.completed" {
				data, _ = sjson.SetBytes(data, "response.error.message", "original failure")
			}

			out, emit, err := projection.project(data)
			require.NoError(t, err)
			require.True(t, emit)
			require.Equal(t, "9007199254740993", gjson.GetBytes(out, "response.usage.total_tokens").Raw)

			if terminal == "response.completed" {
				require.Len(t, gjson.GetBytes(out, "response.output").Array(), 1)
				requireCompactionSummary(t, projection.state.codec, t.Name(), gjson.GetBytes(out, "response.output.0.encrypted_content").String(), "final-summary")
				require.Len(t, projection.prefix, 2)
				require.Equal(t, "response.output_item.done", gjson.GetBytes(projection.prefix[1], "type").String())
			} else {
				require.Empty(t, projection.prefix)
				require.Equal(t, "original failure", gjson.GetBytes(out, "response.error.message").String())
				require.Empty(t, gjson.GetBytes(out, "response.output").Array())
			}
		})
	}
}

func TestSIWCCompactionCannotPublishWithoutPersistentEncryption(t *testing.T) {
	ctx := context.WithValue(context.Background(), siwcCompactionRequestKey{}, true)
	projection := newSIWCCompactionProjection(ctx)
	_, emit, err := projection.project([]byte(`{"type":"response.completed","response":{"id":"r","status":"completed","output":` + siwcTestCompactOutput + `}}`))
	var failure *Error
	require.ErrorAs(t, err, &failure)
	require.Equal(t, "compaction_state_unavailable", failure.Code)
	require.NotNil(t, failure.Cause, "admin diagnostic must retain the local encryption failure")
	require.False(t, emit)
	require.Empty(t, projection.prefix, "never publish a plaintext or unusable checkpoint")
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
					requireCompactionSummary(t, h.db, responseCacheOwner(7), gjson.GetBytes(event, "item.encrypted_content").String(), "final-summary")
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
				require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf(`{"type":"response.create","model":"gpt-6-astra","previous_response_id":"resp_expired_before_checkpoint","input":[{"type":"compaction","encrypted_content":%q},{"role":"user","content":"continue"}]}`, state))))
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
			require.Contains(t, string(upstream.snapshot()[1].Body), "final-summary")
			require.NotContains(t, string(upstream.snapshot()[1].Body), checkpoint)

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
		require.Equal(t, "gateway_summary", diag.CompactionMode)
		require.False(t, gjson.GetBytes(out, "generate").Exists())
		require.JSONEq(t, string(input[1]), gjson.GetBytes(out, "input.1").Raw)
		require.Equal(t, "text", gjson.GetBytes(out, "text.format.type").String())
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
			require.False(t, gjson.GetBytes(out, "context_management").Exists())
			require.Equal(t, "none", gjson.GetBytes(out, "tool_choice").String())
			require.False(t, siwcHasCompactionTrigger(gjson.GetBytes(out, "input")))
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
				requireCompactionSummary(t, h.db, responseCacheOwner(7), gjson.GetBytes(response, "output.0.encrypted_content").String(), "final-summary")
				require.NotContains(t, string(response), "private-account")
				require.EqualValues(t, 20, gjson.GetBytes(response, "usage.input_tokens").Int())
				id := gjson.GetBytes(response, "id").String()
				require.NotEmpty(t, id)
				seen := upstream.snapshot()
				require.Len(t, seen, 1)
				require.Equal(t, "gpt-6.1-sol", gjson.GetBytes(seen[0].Body, "model").String())
				require.False(t, siwcHasCompactionTrigger(gjson.GetBytes(seen[0].Body, "input")))
				require.False(t, gjson.GetBytes(seen[0].Body, "context_management").Exists())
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
				require.Equal(t, responsesCompactionSummaryPrefix+"final-summary", gjson.GetBytes(seen[1].Body, "input.0.content.0.text").String())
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
	e, a, m := siwcCompactionTestRuntime(t)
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
	require.Equal(t, responsesCompactionSummaryPrefix+"final-summary", gjson.GetBytes(last.Body, "input.0.content.0.text").String())
	require.Len(t, gjson.GetBytes(last.Body, "input").Array(), 2)
	require.NotContains(t, string(last.Body), "old history")
	require.NotContains(t, string(last.Body), "compaction_trigger")
}

func TestSIWCCompactionCredentialChangeRestartsWithoutOldSummary(t *testing.T) {
	e, a, m := siwcCompactionTestRuntime(t)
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
	require.Contains(t, string(seen[1].Body), "unavailable encrypted history has been omitted")
}

func TestSIWCCompactionCannotSucceedWithARefusal(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, a, m := siwcCompactionTestRuntime(t)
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
	e, a, m := siwcCompactionTestRuntime(t)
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
			e, a, m := siwcCompactionTestRuntime(t)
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
	_, history, err := siwcCompletedHistory(input, event)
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
	_, history, err = siwcCompletedHistory(input[:1], event)
	require.NoError(t, err)
	require.Len(t, history, 4)
}
