package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCFlatToolsKeepNamesAndTypedArguments(t *testing.T) {
	body := []byte(`{"model":"gpt-6-astra","input":[{"type":"function_call_output","call_id":"calc-1","output":{"count":9007199254740993123}}],"tools":[{"type":"function","name":"calculate","parameters":{"type":"object"}},{"type":"namespace","name":"files","description":"","tools":[{"type":"custom","name":"read","format":{"type":"text"}}]},{"type":"custom","name":"js","format":{"type":"text"}}],"tool_choice":{"type":"function","name":"calculate"}}`)
	for _, websocket := range []bool{false, true} {
		out, diag, err := prepareSIWCRequest(body, websocket)
		require.NoError(t, err)
		require.Equal(t, 2, diag.AdditionalTools)
		require.Equal(t, "additional_tools", gjson.GetBytes(out, "input.0.type").String())
		require.Equal(t, "developer", gjson.GetBytes(out, "input.0.role").String(), "additional_tools requires role under the public Responses schema")
		require.JSONEq(t, gjson.GetBytes(body, "tools.0").Raw, gjson.GetBytes(out, "input.0.tools.0").Raw)
		require.JSONEq(t, gjson.GetBytes(body, "tools.2").Raw, gjson.GetBytes(out, "input.0.tools.1").Raw)
		require.JSONEq(t, gjson.GetBytes(body, "tools.1").Raw, gjson.GetBytes(out, "tools.0").Raw)
		require.JSONEq(t, gjson.GetBytes(body, "input.0").Raw, gjson.GetBytes(out, "input.1").Raw)
		require.JSONEq(t, gjson.GetBytes(body, "tool_choice").Raw, gjson.GetBytes(out, "tool_choice").Raw)
	}
}

func TestSIWCFileAndToolReplayAcrossHTTPAndAccountChange(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	m.output = []byte(`[{"type":"function_call","id":"fc_private","call_id":"calc-1","namespace":"functions","name":"calculate","arguments":"{\"count\":9007199254740993123}"},{"type":"custom_tool_call","id":"custom_private","call_id":"js-1","namespace":"functions","name":"js","input":"return 7;"},{"type":"reasoning","encrypted_content":"account-bound-secret"}]`)
	body := `{"model":"gpt-6-astra","input":[{"role":"user","content":[{"type":"input_file","filename":"report.pdf","file_data":"data:application/pdf;base64,JVBERi0="},{"type":"input_image","image_url":"data:image/png;base64,iVBORw=="}]}],"tools":[{"type":"namespace","name":"functions","description":"","tools":[{"type":"function","name":"calculate","parameters":{"type":"object"}},{"type":"custom","name":"js","format":{"type":"text"}}]}],"stream":true}`
	first := siwcTestCall(t, e, a, t.Name(), body)
	a.SIWCTransport = "http"
	second := siwcTestCall(t, e, a, t.Name(), fmt.Sprintf(`{"model":"gpt-6-astra","previous_response_id":%q,"input":[{"type":"function_call_output","call_id":"calc-1","output":{"count":9007199254740993123}},{"type":"custom_tool_call_output","call_id":"js-1","output":"7"}],"stream":true}`, first))
	seen := m.snapshot()
	require.Len(t, seen, 2)
	require.JSONEq(t, gjson.Get(body, "input.0").Raw, gjson.GetBytes(seen[1].Body, "input.0").Raw)
	require.Equal(t, "functions", gjson.GetBytes(seen[1].Body, "input.1.namespace").String())
	require.Equal(t, "calc-1", gjson.GetBytes(seen[1].Body, "input.1.call_id").String())
	require.Equal(t, `{"count":9007199254740993123}`, gjson.GetBytes(seen[1].Body, "input.1.arguments").String())
	require.Equal(t, "return 7;", gjson.GetBytes(seen[1].Body, "input.2.input").String())
	require.False(t, gjson.GetBytes(seen[1].Body, "input.1.id").Exists())
	require.Equal(t, "9007199254740993123", gjson.GetBytes(seen[1].Body, "input.4.output.count").Raw)
	b := &auth.Account{DBID: a.ID() + 1, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, SIWCRegistrationID: "second-registration", SIWCTransport: "ws", Models: []string{"gpt-6-astra"}, Status: auth.StatusReady}
	siwcTestCall(t, e, b, t.Name(), siwcTestBody(second, "continue"))
	last := m.snapshot()[2]
	require.Equal(t, "ws", last.Transport)
	require.NotEqual(t, seen[0].Connection, last.Connection)
	require.False(t, gjson.GetBytes(last.Body, "previous_response_id").Exists())
	require.NotContains(t, string(last.Body), "account-bound-secret")
	require.Contains(t, string(last.Body), "JVBERi0=")
	require.Contains(t, string(last.Body), "9007199254740993123")
	require.Equal(t, "calc-1", gjson.GetBytes(last.Body, "input.1.call_id").String())
}

func TestSIWCProxyChangeDoesNotReuseConnectionID(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "first"))
	resp, err := e.execute(context.Background(), a, []byte(siwcTestBody(first, "new route")), "proxy-b", t.Name(), "session-a")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	seen := m.snapshot()
	require.Len(t, seen, 2)
	require.NotEqual(t, seen[0].Connection, seen[1].Connection)
	require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists())
	require.Len(t, gjson.GetBytes(seen[1].Body, "input").Array(), 3)
}

func TestSIWCHTTPFileHistoryIsReplayedEveryTurn(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	body := `{"model":"gpt-6-astra","input":[{"role":"user","content":[{"type":"input_file","filename":"report.pdf","file_data":"data:application/pdf;base64,JVBERi0="},{"type":"input_image","image_url":"data:image/png;base64,iVBORw=="}]}],"stream":true}`
	first := siwcTestCall(t, e, a, t.Name(), body)
	second := siwcTestCall(t, e, a, t.Name(), siwcTestBody(first, "explain the PDF"))
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(second, "compare it with the image"))
	seen := m.snapshot()
	require.Len(t, seen, 3)
	for i, req := range seen {
		require.Equal(t, "http", req.Transport)
		require.False(t, gjson.GetBytes(req.Body, "previous_response_id").Exists())
		require.False(t, gjson.GetBytes(req.Body, "store").Bool())
		require.True(t, gjson.GetBytes(req.Body, "stream").Bool())
		require.JSONEq(t, gjson.Get(body, "input.0").Raw, gjson.GetBytes(req.Body, "input.0").Raw)
		require.Len(t, gjson.GetBytes(req.Body, "input").Array(), 2*i+1)
	}
}

func TestSIWCExpired401RefreshesExactlyOnce(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, rejectFresh := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reject-fresh=%t", mode, rejectFresh), func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				a.SIWCTransport = mode
				var requests, refreshes atomic.Int32
				var rotated atomic.Bool
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					if r.Header.Get("Authorization") == "Bearer expired-at" || rejectFresh {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(401)
						_, _ = io.WriteString(w, `{"error":{"code":"token_expired","message":"token has expired"}}`)
						return
					}
					m.ServeHTTP(w, r)
				}))
				defer server.Close()
				defer e.close()
				e.endpoint = server.URL
				e.credentials = func(_ context.Context, _ *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
					if rejected != "" {
						require.Equal(t, "expired-at", rejected)
						refreshes.Add(1)
						rotated.Store(true)
					}
					token := "expired-at"
					if rotated.Load() {
						token = "fresh-at"
					}
					return &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_test", Subject: "owner", AccessToken: token, Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}, 1, nil
				}
				resp, err := e.execute(context.Background(), a, []byte(siwcTestBody("", "hello")), "", t.Name(), "session")
				require.NoError(t, err)
				data, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				_ = resp.Body.Close()
				require.EqualValues(t, 1, refreshes.Load())
				require.EqualValues(t, 2, requests.Load())
				if rejectFresh {
					require.Equal(t, 401, resp.StatusCode)
				} else {
					require.Equal(t, 200, resp.StatusCode)
					require.Contains(t, string(data), "response.completed")
				}
			})
		}
	}
}

func TestSIWCCancellationReleasesUpstreamAndPoolLease(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, compact := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/compact=%t", mode, compact), func(t *testing.T) {
				e, a, _ := siwcTestRuntime(t)
				if compact {
					e.compactionCodec = siwcCompactionTestCodec(t)
				}
				a.SIWCTransport = mode
				closed := make(chan struct{})
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					defer close(closed)
					if mode == "ws" {
						conn, err := ws.Accept(w, r, nil)
						if err != nil {
							return
						}
						defer conn.CloseNow()
						if _, _, err = conn.Read(r.Context()); err != nil {
							return
						}
						_ = conn.Write(r.Context(), ws.MessageText, []byte(`{"type":"response.created","response":{"id":"resp_pending"}}`))
						_, _, _ = conn.Read(r.Context())
						return
					}
					_, _ = io.Copy(io.Discard, r.Body)
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_pending\"}}\n\n")
					w.(http.Flusher).Flush()
					<-r.Context().Done()
				}))
				defer server.Close()
				defer e.close()
				e.endpoint = server.URL
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				body := []byte(siwcTestBody("", "hello"))
				if compact {
					body = appendCompactionTriggerToResponsesBody(body)
				}
				resp, err := e.execute(ctx, a, body, "", t.Name(), "session")
				require.NoError(t, err)
				buf := make([]byte, 256)
				_, err = resp.Body.Read(buf)
				require.NoError(t, err)
				cancel()
				require.NoError(t, resp.Body.Close())
				select {
				case <-closed:
				case <-time.After(3 * time.Second):
					t.Fatal("upstream did not observe cancellation")
				}
				require.Eventually(t, func() bool {
					e.mu.Lock()
					defer e.mu.Unlock()
					for _, p := range e.connections {
						if p.active != 0 {
							return false
						}
					}
					return true
				}, time.Second, time.Millisecond)
				require.NotEqual(t, responseCacheLookupHit, getResponseCacheForReplay(siwcHistoryOwner(t.Name()), "resp_pending").Kind)
			})
		}
	}
}

func TestSIWCMixedPoolKeepsModelAndGroupScope(t *testing.T) {
	h, _, a, m := siwcTestHandler(t)
	a.Models = []string{"gpt-6.1-sol"}
	a.GroupIDs = []int64{20}
	h.store.SetAPIKeyAllowedGroups(7, []int64{20})
	native := &auth.Account{DBID: a.ID() + 1, GroupIDs: []int64{10}, AccessToken: "never-native", Status: auth.StatusReady, SchedulerPriority: 1000}
	relay := &auth.Account{DBID: a.ID() + 2, UpstreamType: auth.UpstreamOpenAIResponses, GroupIDs: []int64{10}, BaseURL: "http://127.0.0.1:1", APIKey: "never-api", Models: []string{"gpt-6.1-sol"}, SchedulerPriority: 1000}
	h.store.AddAccount(native)
	h.store.AddAccount(relay)
	row, err := h.db.GetAPIKeyByID(context.Background(), 7)
	require.NoError(t, err)
	row.AllowedGroupIDs = []int64{20}
	c, w := rawRoutingTestContext(row, "/v1/responses", []byte(`{"model":"gpt-6.1-sol","input":"hello","stream":true}`), http.Header{})
	c.Set(contextAPIKeyRow, row)
	c.Set(contextAPIKeyID, int64(7))
	h.Responses(c)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Len(t, m.snapshot(), 1)
	require.Equal(t, "gpt-6.1-sol", gjson.GetBytes(m.snapshot()[0].Body, "model").String(), "Codex/BPS model mapping must not rewrite SIWC models")
	require.Zero(t, atomic.LoadInt64(&a.ActiveRequests))
	require.Zero(t, atomic.LoadInt64(&native.ActiveRequests))
	require.Zero(t, atomic.LoadInt64(&relay.ActiveRequests))
	filter := applyAPIRelayDispatchScope(c, func(candidate *auth.Account) bool { return candidate.InAnyGroup(map[int64]struct{}{20: {}}) })
	next := &auth.Account{DBID: a.ID() + 3, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, GroupIDs: []int64{20}}
	outside := &auth.Account{DBID: a.ID() + 4, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, GroupIDs: []int64{30}}
	require.True(t, filter(next))
	require.False(t, filter(outside))
	native.GroupIDs, relay.GroupIDs = []int64{20}, []int64{20}
	require.False(t, filter(native))
	require.False(t, filter(relay))
	require.NotContains(t, strings.ToLower(w.Body.String()), "mock-token")
}
