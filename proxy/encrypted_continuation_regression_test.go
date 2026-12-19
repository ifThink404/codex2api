package proxy

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestEncryptedFunctionOutputRecoveryKeepsTask(t *testing.T) {
	failure := []byte(`{"error":{"type":"invalid_request_error","message":"Encrypted function output content could not be decrypted or decoded."}}`)
	require.True(t, isInvalidEncryptedContentError(400, failure))
	token := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte("TASK_RESULT_357"))
	body := []byte(fmt.Sprintf(`{"input":[{"type":"reasoning","id":"rs_keep","encrypted_content":"unrelated"},{"type":"function_call_output","id":"old-output","call_id":"call-1","output":[{"type":"input_text","text":"prefix"},{"type":"encrypted_content","encrypted_content":%q}]}]}`, token))
	selection := selectRejectedEncryptedContent(body, failure)
	out, diagnostic := applyEncryptedRecovery(body, selection)
	require.Equal(t, "recovered", diagnostic.Result)
	require.Equal(t, "unrelated", gjson.GetBytes(out, "input.0.encrypted_content").String())
	require.Equal(t, "call-1", gjson.GetBytes(out, "input.1.call_id").String())
	require.Equal(t, "TASK_RESULT_357", gjson.GetBytes(out, "input.1.output.1.text").String())
	require.False(t, gjson.GetBytes(out, "input.1.id").Exists())

	opaque, err := sjson.SetBytes(body, "input.1.output.1.encrypted_content", "real-provider-cipher")
	require.NoError(t, err)
	out, diagnostic = applyEncryptedRecovery(opaque, selectRejectedEncryptedContent(opaque, failure))
	require.Equal(t, "plaintext_required", diagnostic.Result)
	require.Equal(t, opaque, out, "an unavailable result must not become a successful empty tool result")
	for _, code := range []string{"rate_limit_exceeded", "invalid_api_key", "subscription_sharing_usage_limit_exceeded"} {
		quoted, err := sjson.SetBytes(failure, "error.code", code)
		require.NoError(t, err)
		require.False(t, isInvalidEncryptedContentError(400, quoted))
	}
}

func TestPassiveStickyCipherSurvivesIngressPreflight(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newRootlessPassiveModelTestHandler(t)
	a := &auth.Account{DBID: 9971, AccountID: "sticky-cipher-owner", AccessToken: "test", Status: auth.StatusReady, Models: []string{"gpt-6.1-sol"}}
	h.store.AddAccount(a)
	initial := []byte(`{"model":"gpt-6.1-sol","input":"task"}`)
	first := passiveStickyTestContext(testLeafSessionA, testLeafSessionA, "agent_created_thread", 0)
	identity := h.resolveRequestSessionIdentityForContext(first, initial)
	key := capacityAwareSessionAffinityKey(identity, 101)
	h.store.BindSessionAffinity(key, a, "")
	require.Nil(t, h.configureSessionModelAffinity(first, identity, key, "gpt-6.1-sol", "gpt-6.1-sol", false, initial))
	require.Nil(t, h.commitRelaxedAccountFallback(first, a, relaxedAccountFallbackFromContext(first.Request.Context())))
	const item = `{"type":"agent_message","id":"amsg_sticky","content":[{"type":"encrypted_content","encrypted_content":"owned-task-cipher"}]}`
	h.recordResponseContextProvenance(first, a, []byte(`{"output":[`+item+`]}`))
	body := []byte(`{"model":"gpt-6.1-sol","input":[` + item + `,{"role":"user","content":"continue"}]}`)
	next := passiveStickyTestContext(testLeafSessionA, testLeafSessionA, "agent_created_thread", 1)
	identity = h.resolveRequestSessionIdentityForContext(next, body)
	require.Equal(t, key, capacityAwareSessionAffinityKey(identity, 101))
	require.Nil(t, h.configureSessionModelAffinity(next, identity, key, "gpt-6.1-sol", "gpt-6.1-sol", false, body), "preflight must consult the existing scoped owner before rejecting its ciphertext")
	require.Nil(t, h.commitRelaxedAccountFallback(next, a, relaxedAccountFallbackFromContext(next.Request.Context())))
	out, _, err := PrepareSessionRestartOutbound(next.Request.Context(), a, body, next.Request.Header)
	require.NoError(t, err)
	require.Contains(t, string(out), "owned-task-cipher")
	other := &auth.Account{DBID: 9972, AccountID: "other-owner", AccessToken: "test", Status: auth.StatusReady}
	require.Nil(t, h.commitRelaxedAccountFallback(next, other, relaxedAccountFallbackFromContext(next.Request.Context())))
	restarted, _, err := PrepareSessionRestartOutbound(next.Request.Context(), other, body, next.Request.Header)
	require.NoError(t, err)
	require.NotContains(t, string(restarted), "owned-task-cipher", "a scheduling change must not borrow the previous owner's proof")
	require.Contains(t, string(restarted), "unavailable")
	sw := &auth.Account{DBID: 9974, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, Models: []string{"gpt-6.1-sol"}}
	require.Nil(t, h.commitRelaxedAccountFallback(next, sw, relaxedAccountFallbackFromContext(next.Request.Context())))
	require.Equal(t, 1, relaxedAccountFallbackFromContext(next.Request.Context()).Cleanup.EncryptedContext.OmittedParts, "native preview proofs must not bypass the SW registration boundary")
}

func TestPassiveChildLocalRootFindsExistingParent(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newRootlessPassiveModelTestHandler(t)
	parent := &auth.Account{DBID: 9981, AccountID: "parent", AccessToken: "test", Status: auth.StatusReady, Models: []string{"gpt-6.1-sol"}}
	h.store.AddAccount(parent)
	h.store.BindSessionAffinity(sessionAffinityKey(testRootSessionA, 101), parent, "")
	c := passiveStickyTestContext(testLeafSessionA, testLeafSessionA, "agent_created_thread", 1)
	metadata, err := sjson.Set(c.GetHeader(codexTurnMetadataHeader), "parent_thread_id", testRootSessionA)
	require.NoError(t, err)
	c.Request.Header.Set(codexTurnMetadataHeader, metadata)
	body := []byte(`{"model":"gpt-6.1-sol","input":"child task"}`)
	identity := h.resolveRequestSessionIdentityForContext(c, body)
	require.Nil(t, relaxedAccountFallbackFromContext(c.Request.Context()), "a child-local session ID must not hide its known scoped parent")
	require.Equal(t, testRootSessionA, identity.affinityID)
	require.True(t, identity.requiresRootAccount)
	root := h.resolveRequestRootSessionIdentityForContext(c, body)
	require.Equal(t, testLeafSessionA, root.sessionID, "routing recovery must not rewrite client identity")
	// A different key cannot borrow the parent's binding, even with the same IDs.
	c.Set(contextAPIKeyID, int64(102))
	identity = h.resolveRequestSessionIdentityForContext(c, body)
	require.NotNil(t, relaxedAccountFallbackFromContext(c.Request.Context()))
	require.NotEqual(t, testRootSessionA, identity.affinityID)
	// A known child's own owner still takes priority over lineage.
	child := &auth.Account{DBID: 9982, AccountID: "child", AccessToken: "test", Status: auth.StatusReady, Models: []string{"gpt-6.1-sol"}}
	h.store.AddAccount(child)
	h.store.BindSessionAffinity(sessionAffinityKey(testLeafSessionA, 101), child, "")
	c.Set(contextAPIKeyID, int64(101))
	identity = h.resolveRequestSessionIdentityForContext(c, body)
	require.Nil(t, relaxedAccountFallbackFromContext(c.Request.Context()))
	require.Equal(t, testLeafSessionA, identity.affinityID)
}

func TestPassiveSWChildLocalRootRetainsParentGrantAndEncryptedResult(t *testing.T) {
	enableStickyFallbackTest(t)
	e, account, mock, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	account.SIWCTransport = "ws"
	call := func(child bool) *siwcContinuationDiagnostic {
		c := passiveStickyTestContext(testRootSessionA, testRootSessionA, "user", 0)
		body := []byte(`{"model":"gpt-6-astra","stream":true,"input":"start task"}`)
		if child {
			c = passiveStickyTestContext(testLeafSessionA, testLeafSessionA, "agent_created_thread", 1)
			metadata, err := sjson.Set(c.GetHeader(codexTurnMetadataHeader), "parent_thread_id", testRootSessionA)
			require.NoError(t, err)
			c.Request.Header.Set(codexTurnMetadataHeader, metadata)
			body = []byte(`{"model":"gpt-6-astra","stream":true,"input":[{"type":"function_call","call_id":"call-1","name":"work","arguments":"{}"},{"type":"function_call_output","call_id":"call-1","output":[{"type":"encrypted_content","encrypted_content":"parent-grant-tool-result"}]},{"role":"user","content":"continue the task"}]}`)
		}
		c.Request = c.Request.WithContext(ensureTransportTrace(c.Request.Context()))
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		require.Nil(t, relaxedAccountFallbackFromContext(c.Request.Context()))
		key := capacityAwareSessionAffinityKey(identity, 101)
		selected, _, _ := h.nextAccountForSessionWithDispatchGuard(key, 101, nil, nil, auth.DispatchPolicyStandard)
		require.Same(t, account, selected)
		require.Nil(t, h.configureSessionModelAffinity(c, identity, key, "gpt-6-astra", "gpt-6-astra", false, body))
		h.bindAccountSession(c, key, account, "")
		resp, err := ExecuteSIWCRequest(c.Request.Context(), account, body, "")
		require.NoError(t, err)
		require.Equal(t, 200, resp.StatusCode)
		_, err = io.Copy(io.Discard, resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		h.store.Release(selected)
		return snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC
	}
	parent, child := call(false), call(true)
	require.Equal(t, parent.Agent.RegistrationID, child.Agent.RegistrationID)
	require.Equal(t, "parent_session", child.Agent.Reason)
	require.Len(t, mock.snapshot(), 2)
	require.Contains(t, string(mock.snapshot()[1].Body), "parent-grant-tool-result")
	require.Contains(t, string(mock.snapshot()[1].Body), "continue the task")
}

func TestRelaxedInvalidCipherEnvelopeExportsFallbackEvidence(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newServiceErrorTestHandler(t)
	h.store.SetPassiveInternalModelsEnabled(true)
	body := []byte(`{"model":"gpt-6.1-sol","input":{"type":"function_call_output","call_id":"c","output":[{"type":"encrypted_content","encrypted_content":"private-task-cipher"}]}}`)
	router := gin.New()
	router.Use(h.ServiceErrorMiddleware())
	router.POST("/v1/responses", func(c *gin.Context) {
		c.Set(contextAPIKeyID, int64(101))
		captureUsageRequestIngress(c, body)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		key := capacityAwareSessionAffinityKey(identity, 101)
		failure := h.configureSessionModelAffinity(c, identity, key, "gpt-6.1-sol", "gpt-6.1-sol", false, body)
		require.NotNil(t, failure)
		api.SendErrorWithStatus(c, failure, http.StatusBadRequest)
	})
	c := passiveStickyTestContext(testLeafSessionA, testLeafSessionA, "agent_created_thread", 1)
	c.Request.URL.Path = "/v1/responses"
	c.Request.Body = io.NopCloser(strings.NewReader(string(body)))
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, c.Request)
	require.Equal(t, http.StatusBadRequest, recorder.Code)
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 1)
	diagnostic := page.Items[0].RelaxedAccountFallback
	require.Equal(t, "passive_parent_missing", gjson.GetBytes(diagnostic, "reason").String())
	require.Equal(t, "missing", gjson.GetBytes(diagnostic, "parent_lookup").String())
	require.Equal(t, "context_required", gjson.GetBytes(diagnostic, "context_preflight").String())
	require.NotContains(t, string(diagnostic), "private-task-cipher")
	require.NotContains(t, string(diagnostic), testLeafSessionA)
	require.NotContains(t, recorder.Body.String(), "parent_lookup", "only administrators receive routing diagnostics")
}

func TestEncryptedFunctionOutputHTTPRecoveryKeepsOriginalAccount(t *testing.T) {
	old := CurrentRuntimeSettings()
	ApplyRuntimeSettings(DefaultRuntimeSettings())
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	var bodies [][]byte
	var owners []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		bodies = append(bodies, body)
		owners = append(owners, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		if len(bodies) == 1 {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":{"type":"invalid_request_error","message":"Encrypted function output content could not be decrypted or decoded."}}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"resp_ok","object":"response","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"ok"}]}]}`)
	}))
	t.Cleanup(upstream.Close)
	store := newOpenAIResponsesRelayStore(upstream.URL)
	t.Cleanup(store.Stop)
	store.AddAccount(&auth.Account{DBID: 2, UpstreamType: auth.UpstreamOpenAIResponses, BaseURL: upstream.URL, APIKey: "second-owner", Models: []string{"gpt-4.1-direct"}, PlanType: "api"})
	h := NewHandler(store, nil, nil, nil)
	token := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte("VERIFIED_TOOL_RESULT"))
	body := fmt.Sprintf(`{"model":"gpt-4.1-direct","input":[{"type":"reasoning","encrypted_content":"keep-reasoning"},{"type":"function_call","call_id":"c","name":"work","arguments":"{}"},{"type":"function_call_output","call_id":"c","output":[{"type":"encrypted_content","encrypted_content":%q}]},{"role":"user","content":"continue"}],"stream":false}`, token)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
	h.Responses(c)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Len(t, bodies, 2)
	require.Equal(t, owners[0], owners[1])
	require.Contains(t, string(bodies[1]), "VERIFIED_TOOL_RESULT")
	require.Contains(t, string(bodies[1]), "keep-reasoning")
	require.NotContains(t, string(bodies[1]), token)
}

func TestEncryptedFunctionOutputStreamMemoryPreservesDeliveredBytes(t *testing.T) {
	previous := rejectedEncryptedContent
	rejectedEncryptedContent = &encryptedContentMemory{now: time.Now}
	t.Cleanup(func() { rejectedEncryptedContent = previous })
	account := &auth.Account{DBID: 9973, CredentialGeneration: 1}
	token := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte("RESTORED_STREAM_RESULT"))
	body := []byte(fmt.Sprintf(`{"input":[{"type":"function_call_output","call_id":"c","output":[{"type":"encrypted_content","encrypted_content":%q}]}]}`, token))
	_, attempt := prepareEncryptedContentAttempt(context.Background(), account, body, "child", nil)
	wire := "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{\"message\":\"Encrypted function output content could not be decrypted or decoded.\"}}}\n\n"
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(wire))}
	attempt.observeResponse(resp, body)
	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, wire, string(got))
	next, _ := prepareEncryptedContentAttempt(context.Background(), account, body, "child", nil)
	require.Contains(t, string(next), "RESTORED_STREAM_RESULT")
	require.NotContains(t, string(next), token)
	next, _ = prepareEncryptedContentAttempt(context.Background(), account, body, "sibling", nil)
	require.Equal(t, body, next)
}

func TestSIWCTransientHandshakeRetriesSameOwnerBeforePayload(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	var handshakes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && handshakes.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "upstream connect error before headers: connection timeout")
			return
		}
		mock.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return server.Client(), nil }
	ctx := ensureTransportTrace(t.Context())
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "keep the task")), "", "owner", "session")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.EqualValues(t, 2, handshakes.Load())
	require.Len(t, mock.snapshot(), 1, "only one inference payload may be sent")
	require.Equal(t, "ws", mock.snapshot()[0].Transport)
	diagnostic := snapshotUpstreamTrace(ctx).Transport.SIWC.Websocket
	require.Equal(t, 1, diagnostic.HandshakeRetries)
	require.Equal(t, 503, diagnostic.HandshakeRetryStatus)
	require.Equal(t, 101, diagnostic.HandshakeStatus)
}

func TestSIWCHandshakeRetryBoundAndAuthoritativeStatuses(t *testing.T) {
	for _, tc := range []struct {
		status     int
		retryAfter string
		attempts   int32
	}{{503, "", 2}, {502, "", 2}, {504, "", 2}, {503, "2", 1}, {401, "", 1}, {403, "", 1}, {429, "", 1}} {
		t.Run(fmt.Sprintf("%d/retry_after_%s", tc.status, tc.retryAfter), func(t *testing.T) {
			e, a, _ := siwcTestRuntime(t)
			var attempts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				require.Equal(t, http.MethodGet, r.Method, "no inference may be sent before a successful handshake")
				w.Header().Set("Retry-After", tc.retryAfter)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, `{"error":{"message":"original failure"}}`)
			}))
			t.Cleanup(server.Close)
			e.endpoint = server.URL
			e.client = func(string) (*http.Client, error) { return server.Client(), nil }
			resp, err := e.execute(t.Context(), a, []byte(siwcTestBody("", "task")), "", "owner", "session")
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, tc.status, resp.StatusCode)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Contains(t, string(body), "original failure")
			require.Equal(t, tc.attempts, attempts.Load())
		})
	}
}
