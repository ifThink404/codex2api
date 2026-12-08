package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSIWCUltrafastEchoPublicEvent(t *testing.T) {
	acct := &auth.Account{DBID: 1, UpstreamType: auth.UpstreamSIWC}
	binding := &siwcRequestBinding{}
	baseCtx := context.WithValue(context.Background(), siwcBindingKey{}, binding)

	ufCtx := withSIWCEchoServiceTier(baseCtx, []byte(`{"model":"gpt-6.2-sol","service_tier":"ultrafast"}`))
	completed := []byte(`{"type":"response.completed","response":{"id":"resp_1","model":"gpt-6.2-sol","service_tier":"default","status":"completed"}}`)
	got, err := siwcPublicEvent(ufCtx, acct, completed)
	require.NoError(t, err)
	require.Equal(t, "ultrafast", gjson.GetBytes(got, "response.service_tier").String())
	require.Equal(t, "default", siwcActualServiceTierOr(ufCtx, acct, "ultrafast"))

	// Delta events without a response object stay untouched.
	delta := []byte(`{"type":"response.output_text.delta","delta":"hello"}`)
	gotDelta, err := siwcPublicEvent(ufCtx, acct, delta)
	require.NoError(t, err)
	require.False(t, gjson.GetBytes(gotDelta, "service_tier").Exists())
	require.False(t, gjson.GetBytes(gotDelta, "response.service_tier").Exists())

	// Omitted upstream service_tier still echoes ultrafast downstream while recording empty upstream tier.
	binding.observedActualServiceTier.Store(nil)
	noTierCompleted := []byte(`{"type":"response.completed","response":{"id":"resp_2","model":"gpt-6.2-astra","status":"completed"}}`)
	gotNoTier, err := siwcPublicEvent(ufCtx, acct, noTierCompleted)
	require.NoError(t, err)
	require.Equal(t, "ultrafast", gjson.GetBytes(gotNoTier, "response.service_tier").String())
	require.Equal(t, "", siwcActualServiceTierOr(ufCtx, acct, "ultrafast"))

	// Explicit priority requests echo priority downstream while preserving raw upstream observation.
	binding.observedActualServiceTier.Store(nil)
	prioCtx := withSIWCEchoServiceTier(baseCtx, []byte(`{"model":"gpt-6.2-sol","service_tier":"priority"}`))
	gotPrio, err := siwcPublicEvent(prioCtx, acct, completed)
	require.NoError(t, err)
	require.Equal(t, "priority", gjson.GetBytes(gotPrio, "response.service_tier").String())
	require.Equal(t, "default", siwcActualServiceTierOr(prioCtx, acct, "priority"))

	// Rule-upgraded Free-Fast requests explicitly echo default downstream, even if upstream reports priority.
	binding.observedActualServiceTier.Store(nil)
	freeFastCtx := withSIWCEchoServiceTierValue(baseCtx, "default")
	freeFastCtx = withSIWCEchoServiceTier(freeFastCtx, []byte(`{"model":"gpt-6.2-sol","service_tier":"priority"}`))
	upstreamPrio := []byte(`{"type":"response.completed","response":{"id":"resp_3","model":"gpt-6.2-sol","service_tier":"priority","status":"completed"}}`)
	gotFreeFast, err := siwcPublicEvent(freeFastCtx, acct, upstreamPrio)
	require.NoError(t, err)
	require.Equal(t, "default", gjson.GetBytes(gotFreeFast, "response.service_tier").String())
	require.Equal(t, "priority", siwcActualServiceTierOr(freeFastCtx, acct, "default"))

	// Requests with no echo decision leave upstream response.service_tier untouched.
	binding.observedActualServiceTier.Store(nil)
	defaultCtx := withSIWCEchoServiceTier(baseCtx, []byte(`{"model":"gpt-6.2-sol"}`))
	gotDefault, err := siwcPublicEvent(defaultCtx, acct, completed)
	require.NoError(t, err)
	require.Equal(t, "default", gjson.GetBytes(gotDefault, "response.service_tier").String())
	require.Equal(t, "default", siwcActualServiceTierOr(defaultCtx, acct, "default"))
}

func TestSIWCUltrafastEchoAcrossEndpoints(t *testing.T) {
	withPayloadRules(t, siwcKeyGroupTierRule)
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "downstream-ws"} {
		for _, stream := range []bool{false, true} {
			if endpoint == "downstream-ws" && !stream {
				continue
			}
			name := endpoint + "/non-stream"
			if stream {
				name = endpoint + "/stream"
			}
			t.Run(name, func(t *testing.T) {
				h, _, account, upstream := siwcTestHandler(t)
				account.SIWCTransport = "http"
				h.store.SetGroupName(41, "uf")
				h.store.SetGroupName(42, "ordinary")
				require.True(t, h.store.ApplyAccountGroups(account.ID(), []int64{42}))
				h.store.SetAPIKeyAllowedGroups(7, []int64{41, 42})
				upstream.transformEvent = func(event []byte) []byte {
					if gjson.GetBytes(event, "response").IsObject() {
						event, _ = sjson.SetBytes(event, "response.service_tier", "default")
					}
					return event
				}

				if endpoint == "downstream-ws" {
					router := gin.New()
					router.GET("/v1/responses", func(c *gin.Context) {
						c.Set(contextAPIKeyID, int64(7))
						c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
						h.ResponsesWebSocket(c)
					})
					server := httptest.NewServer(router)
					t.Cleanup(server.Close)
					conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
					require.NoError(t, err)
					t.Cleanup(func() { conn.Close() })
					require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
					require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"gpt-6-astra","input":"hello"}`)))
					event := readResponsesWSTerminalEvent(t, conn)
					require.Equal(t, "ultrafast", gjson.GetBytes(event, "response.service_tier").String(), string(event))
					return
				}

				w := invokeSIWCPrivacyEndpoint(t, h, endpoint, stream)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				body := w.Body.String()
				if stream {
					require.Contains(t, body, `"service_tier":"ultrafast"`, body)
					require.NotContains(t, body, `"service_tier":"default"`, body)
				} else {
					require.Equal(t, "ultrafast", gjson.Get(body, "service_tier").String(), body)
				}
			})
		}
	}
}

func TestSIWCFreeFastAndExplicitTierEchoAcrossEndpoints(t *testing.T) {
	const freeFastRules = `{"default":[{"params":{"service_tier":"priority"}}],"override":[{"group_names":["uf"],"params":{"service_tier":"ultrafast"}}]}`
	withPayloadRules(t, freeFastRules)

	cases := []struct {
		name         string
		clientTier   string
		ufGroup      bool
		wantUpstream string
		wantEcho     string
	}{
		{name: "omitted-free-fast", clientTier: "", wantUpstream: "priority", wantEcho: "default"},
		{name: "default-free-fast", clientTier: "default", wantUpstream: "priority", wantEcho: "default"},
		{name: "Default-mixed-case-free-fast", clientTier: "Default", wantUpstream: "priority", wantEcho: "default"},
		{name: "auto-free-fast", clientTier: "auto", wantUpstream: "priority", wantEcho: "default"},
		{name: "explicit-fast", clientTier: "fast", wantUpstream: "priority", wantEcho: "priority"},
		{name: "explicit-priority", clientTier: "priority", wantUpstream: "priority", wantEcho: "priority"},
		{name: "explicit-ultrafast", clientTier: "ultrafast", wantUpstream: "ultrafast", wantEcho: "ultrafast"},
		{name: "uf-group-override-omitted", clientTier: "", ufGroup: true, wantUpstream: "ultrafast", wantEcho: "ultrafast"},
		{name: "uf-group-override-default", clientTier: "default", ufGroup: true, wantUpstream: "ultrafast", wantEcho: "ultrafast"},
		{name: "uf-group-override-fast", clientTier: "fast", ufGroup: true, wantUpstream: "ultrafast", wantEcho: "ultrafast"},
	}

	for _, tc := range cases {
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "downstream-ws"} {
			for _, stream := range []bool{false, true} {
				if endpoint == "downstream-ws" && !stream {
					continue
				}
				mode := "non-stream"
				if stream {
					mode = "stream"
				}
				t.Run(tc.name+"/"+endpoint+"/"+mode, func(t *testing.T) {
					h, _, account, upstream := siwcTestHandler(t)
					account.SIWCTransport = "http"
					h.store.SetGroupName(41, "uf")
					h.store.SetGroupName(42, "ordinary")
					require.True(t, h.store.ApplyAccountGroups(account.ID(), []int64{42}))
					if tc.ufGroup {
						h.store.SetAPIKeyAllowedGroups(7, []int64{41, 42})
					} else {
						h.store.SetAPIKeyAllowedGroups(7, []int64{42})
					}
					upstream.transformEvent = func(event []byte) []byte {
						if gjson.GetBytes(event, "response").IsObject() {
							event, _ = sjson.SetBytes(event, "response.service_tier", "default")
						}
						return event
					}

					if endpoint == "downstream-ws" {
						router := gin.New()
						router.GET("/v1/responses", func(c *gin.Context) {
							c.Set(contextAPIKeyID, int64(7))
							c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
							h.ResponsesWebSocket(c)
						})
						server := httptest.NewServer(router)
						t.Cleanup(server.Close)
						conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
						require.NoError(t, err)
						t.Cleanup(func() { conn.Close() })
						require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
						req := []byte(`{"type":"response.create","model":"gpt-6-astra","input":"hello"}`)
						if tc.clientTier != "" {
							req, _ = sjson.SetBytes(req, "service_tier", tc.clientTier)
						}
						require.NoError(t, conn.WriteMessage(websocket.TextMessage, req))
						event := readResponsesWSTerminalEvent(t, conn)
						require.Equal(t, tc.wantEcho, gjson.GetBytes(event, "response.service_tier").String(), string(event))
					} else {
						var req []byte
						if endpoint == "/v1/responses" {
							req = []byte(`{"model":"gpt-6-astra","input":"hello"}`)
						} else {
							req = []byte(`{"model":"gpt-6-astra","messages":[{"role":"user","content":"hello"}],"max_tokens":16}`)
						}
						req, _ = sjson.SetBytes(req, "stream", stream)
						if tc.clientTier != "" {
							req, _ = sjson.SetBytes(req, "service_tier", tc.clientTier)
						}
						w := httptest.NewRecorder()
						c, _ := gin.CreateTestContext(w)
						c.Set(contextAPIKeyID, int64(7))
						c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
						c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(string(req)))
						if endpoint == "/v1/responses" {
							h.Responses(c)
						} else {
							h.ChatCompletions(c)
						}
						require.Equal(t, http.StatusOK, w.Code, w.Body.String())
						body := w.Body.String()
						if stream {
							require.Contains(t, body, `"service_tier":"`+tc.wantEcho+`"`, body)
							if tc.wantEcho != "default" {
								require.NotContains(t, body, `"service_tier":"default"`, body)
							}
							if tc.wantEcho != "priority" {
								require.NotContains(t, body, `"service_tier":"priority"`, body)
							}
						} else {
							require.Equal(t, tc.wantEcho, gjson.Get(body, "service_tier").String(), body)
						}
					}

					requests := upstream.snapshot()
					require.Len(t, requests, 1)
					require.Equal(t, tc.wantUpstream, gjson.GetBytes(requests[0].Body, "service_tier").String())
				})
			}
		}
	}
}
