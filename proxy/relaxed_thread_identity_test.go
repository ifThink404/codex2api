package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func relaxedThreadFixture(t *testing.T, thread string) (http.Header, []byte) {
	t.Helper()
	headers, body := opaqueWindowFixture(t, testRootSessionA, testOpaqueWindow)
	meta, err := sjson.Set(headers.Get(codexTurnMetadataHeader), "thread_id", thread)
	require.NoError(t, err)
	headers.Set(codexTurnMetadataHeader, meta)
	body, err = sjson.SetBytes(body, "client_metadata.thread_id", thread)
	require.NoError(t, err)
	body, err = sjson.SetBytes(body, "client_metadata.x-codex-turn-metadata", meta)
	require.NoError(t, err)
	return headers, body
}

func TestRelaxedThreadProjectionKeepsEncodedMetadataConsistent(t *testing.T) {
	// Intermediaries may rewrite UUIDv7 IDs to UUIDv4 and wrap metadata in
	// strings or nested objects. Verify the same graph survives projection.
	const session = "b54bbf43-61fb-4bb7-bd18-ffbf6aaafcce"
	const thread = "f23705cd-1f45-4c8d-8864-1a46138549be"
	flat := `{"session_id":"` + session + `","thread_id":"` + thread + `","thread_source":"user","request_kind":"turn","window_id":"` + testOpaqueWindow + `"}`
	encode := func(raw string, times int) string {
		for range times {
			value, err := json.Marshal(raw)
			require.NoError(t, err)
			raw = string(value)
		}
		return raw
	}
	variants := map[string]string{
		"flat":         flat,
		"string":       encode(flat, 1),
		"four_strings": encode(flat, 4),
		"embedded":     `{"x-codex-turn-metadata":` + encode(flat, 1) + `}`,
		"underscore":   `{"x_codex_turn_metadata":` + flat + `}`,
		"nested":       `{"client_metadata":{"client_metadata":{"client_metadata":` + encode(flat, 2) + `}}}`,
	}
	for name, metadata := range variants {
		t.Run(name, func(t *testing.T) {
			body := []byte(`{"client_metadata":` + metadata + `,"input":[{"role":"user","content":"` + session + ` ` + thread + `"}],"tools":[]}`)
			original := bytes.Clone(body)
			root := resolveRequestRootSessionIdentityFromSignals(nil, body, collectCodexSessionGraphSignals(nil, body), true)
			require.True(t, root.relaxedThreadRoot)
			require.Equal(t, thread, root.sessionID)
			fallback := codexSessionIdentityFallback{root: thread, thread: thread, replaceRoot: true}
			out := fallback.completeBody(body)
			require.Equal(t, original, body)
			require.Equal(t, gjson.GetBytes(body, "input").Raw, gjson.GetBytes(out, "input").Raw)
			require.Equal(t, gjson.GetBytes(body, "tools").Raw, gjson.GetBytes(out, "tools").Raw)
			graph := resolveRequestRootSessionIdentity(nil, out)
			require.False(t, graph.conflict, graph.conflictReason)
			require.Equal(t, thread, graph.sessionID)
			require.Equal(t, out, fallback.completeBody(out), "projection must be idempotent")
		})
	}
}

func TestRelaxedThreadMetadataViewRetainsTurnHistory(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexForkAccountFallbackEnabled = true; return s })
	account := &auth.Account{DBID: 17, AccountID: accountIdentitySampleAccount}
	headers, body := relaxedThreadFixture(t, testLeafSessionA)
	body, _ = sjson.SetRawBytes(body, "input", []byte(`[{"role":"user","content":"opaque history","internal_chat_message_metadata_passthrough":{"turn_id":"old-local-turn"}}]`))
	fallback := codexSessionIdentityFallback{root: testLeafSessionA, thread: testLeafSessionA, replaceRoot: true, source: "relaxed_thread_root"}
	ctx := context.WithValue(t.Context(), codexSessionIdentityFallbackKey{}, fallback)
	actual := NewCodexTransportFingerprint(account, headers, body, "cache", ctx)
	want := NewCodexTransportFingerprint(account, headers, fallback.completeBody(body), "cache", ctx)
	require.Equal(t, want.identityValues, actual.identityValues)
	require.Equal(t, want.accountIdentityInputs, actual.accountIdentityInputs)
	require.Equal(t, want.accountRequestIdentityInputs, actual.accountRequestIdentityInputs)
	require.Equal(t, want.accountTurnIdentityInputs, actual.accountTurnIdentityInputs)
	require.Equal(t, want.accountIdentityReferences, actual.accountIdentityReferences)
	require.Equal(t, want.accountWindowInputs, actual.accountWindowInputs)
	require.True(t, actual.accountTurnIdentityInputs["old-local-turn"].History)
}

func BenchmarkRelaxedThreadMetadataPreparation(b *testing.B) {
	previous := CurrentRuntimeSettings()
	b.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexForkAccountFallbackEnabled = true; return s })
	account := &auth.Account{DBID: 17, AccountID: accountIdentitySampleAccount}
	fallback := codexSessionIdentityFallback{root: testLeafSessionA, thread: testLeafSessionA, replaceRoot: true, source: "relaxed_thread_root"}
	ctx := context.WithValue(b.Context(), codexSessionIdentityFallbackKey{}, fallback)
	for _, size := range []int{2 << 20, 20 << 20} {
		body := []byte(`{"client_metadata":{"session_id":"` + testRootSessionA + `","thread_id":"` + testLeafSessionA + `","thread_source":"user","request_kind":"turn"},"input":[{"role":"user","content":"` + strings.Repeat("A", size) + `"}]}`)
		for _, fullCopy := range []bool{false, true} {
			b.Run(fmt.Sprintf("%dMiB/full_copy_reference_%t", size>>20, fullCopy), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(body)))
				b.ResetTimer()
				for range b.N {
					input := body
					if fullCopy {
						input = fallback.completeBody(body)
					}
					fp := NewCodexTransportFingerprint(account, nil, input, "cache", ctx)
					if fp.headers.Get(codexSessionIDHeader) != testLeafSessionA {
						b.Fatal("root not normalized")
					}
				}
			})
		}
	}
}

func TestRelaxedRoutingRequestsReachUpstream(t *testing.T) {
	for _, scenario := range []string{"split_thread", "missing_compaction_source", "session_only_strict", "session_only_relaxed"} {
		for _, protocol := range []string{"http_json", "http_sse", "websocket"} {
			t.Run(scenario+"/"+protocol, func(t *testing.T) {
				h, _, account, mock := siwcTestHandler(t)
				previous := CurrentRuntimeSettings()
				t.Cleanup(func() { ApplyRuntimeSettings(previous) })
				UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
					s.CodexForkAccountFallbackEnabled = scenario != "session_only_strict"
					return s
				})
				account.Models = append(account.Models, "gpt-6.1-sol", "gpt-6-astra")
				account.SIWCTransport = "http"
				headers, body := relaxedThreadFixture(t, testLeafSessionA)
				if scenario == "session_only_strict" || scenario == "session_only_relaxed" {
					headers, body = userTurnSessionFixture(testRootSessionA)
				}
				if scenario == "missing_compaction_source" {
					body = accountRoutingTestBody(`,"request_kind":"compaction"`)
					headers = http.Header{}
				}
				body, _ = sjson.SetBytes(body, "stream", protocol != "http_json")
				if protocol == "websocket" {
					router := gin.New()
					router.GET("/v1/responses", func(c *gin.Context) { c.Set(contextAPIKeyID, int64(7)); h.ResponsesWebSocket(c) })
					server := httptest.NewServer(router)
					t.Cleanup(server.Close)
					conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):]+"/v1/responses", headers)
					require.NoError(t, err)
					defer conn.Close()
					body, _ = sjson.SetBytes(body, "type", "response.create")
					require.NoError(t, conn.WriteMessage(websocket.TextMessage, body))
					require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
					for {
						_, event, err := conn.ReadMessage()
						require.NoError(t, err)
						require.NotEqual(t, "error", gjson.GetBytes(event, "type").String(), string(event))
						if gjson.GetBytes(event, "type").String() == "response.completed" {
							break
						}
					}
				} else {
					c, recorder := accountRoutingTestRequest(body)
					c.Set(contextAPIKeyID, int64(7))
					c.Request.Header = headers
					h.Responses(c)
					require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
					if scenario == "missing_compaction_source" {
						require.NotNil(t, usageRequestDiagnosticState(c).RelaxedFallback)
						require.False(t, h.passiveInternalModelsAllowed(c))
					}
				}
				require.Len(t, mock.snapshot(), 1, fmt.Sprintf("%s must dispatch exactly once", scenario))
			})
		}
	}
}

func TestRelaxedThreadKeepsAccountLockAndOutboundMappingIndependent(t *testing.T) {
	h, owner, _, _ := failoverTestSetup(t, false)
	t.Setenv("CODEX_OUTBOUND_SESSION_MODE", "account")
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexForkAccountFallbackEnabled = true; return s })
	var firstKey, firstLock, firstOutbound string
	for _, thread := range []string{testLeafSessionA, testLeafSessionB, testLeafSessionA} {
		headers, body := relaxedThreadFixture(t, thread)
		originalBody, originalHeaders := bytes.Clone(body), headers.Clone()
		c, _ := accountRoutingTestRequest(body)
		c.Request.Header = headers
		captureUsageRequestIngress(c, body)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		require.Equal(t, accountRoutingIndependent, identity.accountRouting())
		require.False(t, identity.requiresRootAccount)
		require.False(t, h.passiveInternalModelsAllowed(c))
		key := capacityAwareSessionAffinityKey(identity, 101)
		require.Equal(t, sessionAffinityKey(thread, 101), key)
		h.store.BindSessionAffinity(key, owner, "")
		beginDispatchSelection(c)
		require.Nil(t, h.configureSessionModelAffinity(c, identity, key, "gpt-5.6-sol", "gpt-5.6-sol", false, body))
		require.Equal(t, owner.ID(), selectionTraceForRequest(c).PinnedAccount())
		require.Nil(t, h.commitSessionContinuity(c, owner))
		lock, ok := promptConversationLockFallbackIdentity(c)
		require.True(t, ok)
		fp := NewCodexTransportFingerprint(owner, headers, body, "cache", c.Request.Context())
		require.NoError(t, fp.ClaimSessionIdentity(c.Request.Context(), owner, "test-key"))
		out := fp.ApplyBody(body)
		outHeaders := http.Header{}
		fp.ApplySessionHeaders(outHeaders)
		out, outHeaders = FinalizeCodexOutboundMetadata(out, outHeaders)
		require.NoError(t, ValidateCodexOutboundMetadata(out, outHeaders))
		outRoot := gjson.GetBytes(out, "client_metadata.session_id").String()
		require.Equal(t, outRoot, gjson.GetBytes(out, "client_metadata.thread_id").String())
		require.Equal(t, outRoot, outHeaders.Get(codexSessionIDHeader))
		require.Equal(t, gjson.GetBytes(body, "input").Raw, gjson.GetBytes(out, "input").Raw)
		require.Equal(t, originalBody, body)
		require.Equal(t, originalHeaders, headers)
		if firstKey == "" {
			firstKey, firstLock, firstOutbound = key, lock.LockKey, outRoot
		} else if thread == testLeafSessionA {
			require.Equal(t, firstKey, key)
			require.Equal(t, firstLock, lock.LockKey)
			require.Equal(t, firstOutbound, outRoot)
		} else {
			require.NotEqual(t, firstKey, key)
			require.NotEqual(t, firstLock, lock.LockKey)
			require.NotEqual(t, firstOutbound, outRoot)
		}
	}
}

func TestRelaxedThreadRequiresUserGraphAndHonorsSignedDecisions(t *testing.T) {
	h := newRootlessPassiveModelTestHandler(t)
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	for _, scenario := range []string{"strict", "relaxed", "missing_source", "background", "root_conflict", "signed_conflict", "signed_unavailable", "signed_resolved"} {
		t.Run(scenario, func(t *testing.T) {
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
				s.CodexForkAccountFallbackEnabled = scenario != "strict"
				return s
			})
			headers, body := relaxedThreadFixture(t, testLeafSessionA)
			if scenario == "missing_source" || scenario == "background" {
				var meta map[string]any
				require.NoError(t, json.Unmarshal([]byte(headers.Get(codexTurnMetadataHeader)), &meta))
				delete(meta, "thread_source")
				if scenario == "background" {
					meta["thread_source"] = "memory_consolidation"
				}
				raw, _ := json.Marshal(meta)
				headers.Set(codexTurnMetadataHeader, string(raw))
				body, _ = sjson.SetBytes(body, "client_metadata.x-codex-turn-metadata", string(raw))
			}
			if scenario == "root_conflict" {
				body, _ = sjson.SetBytes(body, "client_metadata.session_id", testRootSessionB)
			}
			c, _ := accountRoutingTestRequest(body)
			c.Request.Header = headers
			if scenario == "signed_conflict" || scenario == "signed_unavailable" || scenario == "signed_resolved" {
				state := scenario[len("signed_"):]
				c, _ = relaxedTestRequest(t, h, "user", state, body)
				status, policy := h.cachedNewAPIPolicyAuditState(c)
				if scenario == "signed_resolved" {
					// The signed root conflicts with this native graph. Failed
					// verification must not become unsigned compatibility.
					require.Equal(t, "verification_failed", status)
				} else {
					require.Equal(t, "verified", status)
					require.True(t, policy.MetaVerified)
				}
			}
			root := h.resolveRequestRootSessionIdentityForContext(c, body)
			require.Equal(t, scenario == "relaxed", root.relaxedThreadRoot)
			if scenario == "relaxed" {
				require.Equal(t, testLeafSessionA, root.sessionID)
			} else if scenario != "signed_unavailable" && scenario != "signed_resolved" {
				require.True(t, root.conflict)
			}
		})
	}
}
