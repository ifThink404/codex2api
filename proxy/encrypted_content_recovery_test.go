package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func encryptedFailureForItem(id string) []byte {
	b, _ := json.Marshal(map[string]any{"error": map[string]string{"code": "invalid_encrypted_content", "message": "The encrypted content for item " + id + " could not be verified. Reason: encrypted content hydration failed: Encrypted content could not be decrypted or parsed."}})
	return b
}

func TestEncryptedRecoveryTargetsOneRejectedItem(t *testing.T) {
	body := []byte(`{"large":9007199254740993123,"input":[{"type":"reasoning","id":"rs_good","encrypted_content":"good"},{"type":"reasoning","id":"rs_bad","encrypted_content":"bad"},{"role":"user","content":"keep"}]}`)
	for _, failure := range [][]byte{
		encryptedFailureForItem("rs_bad"),
		[]byte(`{"error":{"code":"invalid_encrypted_content","param":"input[1].encrypted_content"}}`),
	} {
		clean, diag := applyEncryptedRecovery(body, selectRejectedEncryptedContent(body, failure))
		require.Equal(t, "recovered", diag.Result)
		require.Equal(t, 1, diag.Removed)
		require.Contains(t, string(clean), "rs_good")
		require.NotContains(t, string(clean), "rs_bad")
		require.Contains(t, string(clean), "9007199254740993123")
		require.Contains(t, string(clean), "keep")
	}
	clean, diag := applyEncryptedRecovery(body, selectRejectedEncryptedContent(body, encryptedFailureForItem("not_in_this_request")))
	require.Equal(t, body, clean)
	require.Equal(t, "not_matched", diag.Result)
	detail := []byte(`{"detail":"The encrypted content for item rs_bad could not be verified. Reason: Encrypted content could not be decrypted or parsed."}`)
	require.True(t, isInvalidEncryptedContentError(400, detail))
	clean, diag = applyEncryptedRecovery(body, selectRejectedEncryptedContent(body, detail))
	require.Equal(t, "recovered", diag.Result)
	require.Contains(t, string(clean), "rs_good")
	require.NotContains(t, string(clean), "rs_bad")
}

func TestEncryptedRecoveryProtectsDelegatedTaskAndToolData(t *testing.T) {
	for _, item := range []string{
		`{"type":"agent_message","id":"amsg_01a1bbfa-1969-7fb1-9106-dea0c2d52f67","content":[{"type":"input_text","text":"Message Type: NEW_TASK\nPayload:\n"},{"type":"encrypted_content","encrypted_content":"opaque-task"}]}`,
		`{"type":"function_call_output","id":"amsg_01a1bbfa-1969-7fb1-9106-dea0c2d52f67","call_id":null,"output":[{"type":"encrypted_content","encrypted_content":"opaque-result"}]}`,
	} {
		body := []byte(`{"input":[{"type":"reasoning","encrypted_content":"valid-history"},` + item + `,{"role":"user","content":"continue"}]}`)
		out, diag := applyEncryptedRecovery(body, selectRejectedEncryptedContent(body, encryptedFailureForItem("amsg 01a1bbfa-1969-7fb1-9106-dea0c2d52f67")))
		require.Equal(t, body, out, "cannot turn a delegated task into an empty header")
		require.Equal(t, "plaintext_required", diag.Result)
		require.Equal(t, 1, diag.Blocked)
		restarted, _, report, err := cleanSessionRestartContext(nil, body, nil)
		require.NoError(t, err, "an explicitly lossy restart may continue with a missing-context notice")
		require.Contains(t, string(restarted), "unavailable")
		require.Contains(t, string(restarted), "continue")
		require.Equal(t, 1, report.EncryptedContext.OmittedParts)
	}
	body := []byte(`{"input":[{"type":"function_call_output","id":"business","call_id":"c","output":{"type":"compaction","encrypted_content":"ordinary-data","amount":9007199254740993123}},{"role":"user","content":"encrypted_content is ordinary text"}]}`)
	out, changed := stripInvalidEncryptedContentFromResponsesBody(body)
	require.False(t, changed)
	require.Equal(t, body, out)
	selection := selectRejectedEncryptedContent(body, encryptedFailureForItem("business"))
	require.Empty(t, selection.digests, "object-valued tool results are not protocol history")
}

func TestEncryptedRecoveryRestoresPortableAgentTask(t *testing.T) {
	token := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte("Calculate 123+234 and return TASK_357"))
	item, _ := json.Marshal(map[string]any{"type": "agent_message", "id": "amsg_task", "author": "/root", "recipient": "/root/child", "content": []any{map[string]string{"type": "input_text", "text": "Payload:\n"}, map[string]string{"type": "encrypted_content", "encrypted_content": token}}})
	body := append(append([]byte(`{"input":[`), item...), []byte(`]}`)...)
	out, diag := applyEncryptedRecovery(body, selectRejectedEncryptedContent(body, encryptedFailureForItem("amsg_task")))
	require.Equal(t, "recovered", diag.Result)
	require.Equal(t, 1, diag.Restored)
	require.Equal(t, "Calculate 123+234 and return TASK_357", gjson.GetBytes(out, "input.0.content.1.text").String())
	require.Equal(t, "/root/child", gjson.GetBytes(out, "input.0.recipient").String())
	require.False(t, gjson.GetBytes(out, "input.0.id").Exists())
	require.NotContains(t, string(out), token)
	out, _, _, err := cleanSessionRestartContext(nil, body, nil)
	require.NoError(t, err)
	require.Contains(t, string(out), "TASK_357")
	require.False(t, gjson.GetBytes(out, "input.0.id").Exists())
}

func TestEncryptedRecoveryMemoryExactStreamAndScope(t *testing.T) {
	previous := rejectedEncryptedContent
	rejectedEncryptedContent = &encryptedContentMemory{now: time.Now}
	t.Cleanup(func() { rejectedEncryptedContent = previous })
	account := &auth.Account{DBID: 51, CredentialGeneration: 1}
	body := []byte(`{"stream":true,"input":[{"type":"reasoning","id":"rs_good","encrypted_content":"good"},{"type":"reasoning","id":"rs_bad","encrypted_content":"bad"}]}`)
	_, attempt := prepareEncryptedContentAttempt(context.Background(), account, body, "child", nil)
	wire := "event: error\ndata: " + string(encryptedFailureForItem("rs_bad")) + "\n\n"
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(wire))}
	attempt.observeResponse(resp, body)
	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, wire, string(got))
	next, _ := prepareEncryptedContentAttempt(context.Background(), account, body, "child", nil)
	require.Contains(t, string(next), "rs_good")
	require.NotContains(t, string(next), "rs_bad")
	next, _ = prepareEncryptedContentAttempt(context.Background(), account, body, "sibling", nil)
	require.Equal(t, body, next)
	bps := &auth.Account{DBID: 51, CredentialGeneration: 1, CodexBPS: true}
	next, _ = prepareEncryptedContentAttempt(context.Background(), bps, body, "child", nil)
	require.Equal(t, body, next)
	// Cipher-only tasks are remembered as unavailable, never silently deleted.
	body = []byte(`{"input":[{"type":"agent_message","id":"amsg_task","content":[{"type":"input_text","text":"Payload:"},{"type":"encrypted_content","encrypted_content":"task"}]}]}`)
	_, attempt = prepareEncryptedContentAttempt(context.Background(), account, body, "child", nil)
	resp = &http.Response{StatusCode: 400, Body: io.NopCloser(bytes.NewReader(encryptedFailureForItem("amsg_task")))}
	attempt.observeResponse(resp, body)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	next, attempt = prepareEncryptedContentAttempt(context.Background(), account, body, "child", nil)
	require.Equal(t, body, next)
}

func TestEncryptedRecoveryHTTPRetryKeepsAccountAndValidHistory(t *testing.T) {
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
			_, _ = w.Write(encryptedFailureForItem("rs_bad"))
			return
		}
		_, _ = io.WriteString(w, `{"id":"resp_ok","object":"response","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"ok"}]}]}`)
	}))
	t.Cleanup(upstream.Close)
	store := newOpenAIResponsesRelayStore(upstream.URL)
	t.Cleanup(store.Stop)
	store.AddAccount(&auth.Account{DBID: 2, UpstreamType: auth.UpstreamOpenAIResponses, BaseURL: upstream.URL, APIKey: "second-owner", Models: []string{"gpt-4.1-direct"}, PlanType: "api"})
	h := NewHandler(store, nil, nil, nil)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-4.1-direct","input":[{"type":"reasoning","id":"rs_good","encrypted_content":"good"},{"type":"reasoning","id":"rs_bad","encrypted_content":"bad"},{"role":"user","content":"answer"}],"stream":false}`))
	h.Responses(c)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Len(t, bodies, 2)
	require.Equal(t, owners[0], owners[1], "recovery must prefer the original account even without session affinity")
	require.Contains(t, string(bodies[1]), "rs_good")
	require.NotContains(t, string(bodies[1]), "rs_bad")
}

func TestEncryptedRecoveryDoesNotRotateOnUnrecoverableFailure(t *testing.T) {
	policy := database.ContinuousRetryPolicy{Enabled: true, CatchAll: true}
	failure := encryptedFailureForItem("amsg_bad")
	require.False(t, continuousRetryHTTPSelected(policy, 400, failure))
	general, rate := 0, 0
	require.False(t, shouldRetryHTTPStatus(400, failure, &general, &rate, 5, 5, policy))
	payload := []byte(`{"type":"response.failed","response":` + string(failure) + `}`)
	outcome := classifyResponseFailedOutcome(payload)
	require.Equal(t, "encrypted_context", outcome.failureKind)
	require.False(t, outcome.penalize)
	require.False(t, shouldTransparentRetryStreamWithBudgets(outcome, &general, &rate, 5, 5, false, nil, nil, policy))
	h := &Handler{}
	disposition := h.httpSessionFailureDispositionForPolicy(400, failure, false, policy)
	require.True(t, disposition.retainAffinity)
	require.False(t, disposition.reportAccount)
	disposition = h.streamSessionFailureDispositionForPolicy(outcome, payload, false, policy)
	require.True(t, disposition.retainAffinity)
	require.False(t, disposition.reportAccount)
	quota, _ := json.Marshal(map[string]any{"error": map[string]string{"code": "usage_limit_reached", "message": gjson.GetBytes(failure, "error.message").String()}})
	require.False(t, isRejectedEncryptedContentFailure(quota), "explicit quota semantics take precedence over quoted ciphertext error text")
	for _, status := range []int{401, 403, 429} {
		payload := []byte(`{"type":"response.failed","response":{"status_code":` + strconv.Itoa(status) + `,"error":{"code":"invalid_encrypted_content"}}}`)
		require.NotEqual(t, "encrypted_context", classifyResponseFailedOutcome(payload).failureKind)
	}
}

func TestEncryptedRecoveryChildScopeWinsSharedIngressHeaders(t *testing.T) {
	previous := rejectedEncryptedContent
	rejectedEncryptedContent = &encryptedContentMemory{now: time.Now}
	t.Cleanup(func() { rejectedEncryptedContent = previous })
	account := &auth.Account{DBID: 51, CredentialGeneration: 1}
	headers := http.Header{"Session_id": {"shared-parent"}, "Session-Id": {"shared-parent"}}
	body := []byte(`{"input":[{"type":"reasoning","id":"rs_bad","encrypted_content":"cipher"}]}`)
	ctx := context.WithValue(context.Background(), encryptedContentSessionKey{}, "child-a")
	_, attempt := prepareEncryptedContentAttempt(ctx, account, body, "", headers)
	resp := &http.Response{StatusCode: 400, Body: io.NopCloser(bytes.NewReader(encryptedFailureForItem("rs_bad")))}
	attempt.observeResponse(resp, body)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	clean, _ := prepareEncryptedContentAttempt(ctx, account, body, "", headers)
	require.NotEqual(t, body, clean)
	ctx = context.WithValue(context.Background(), encryptedContentSessionKey{}, "child-b")
	clean, _ = prepareEncryptedContentAttempt(ctx, account, body, "", headers)
	require.Equal(t, body, clean)
}

func TestEncryptedRecoveryDuplicateValuesCannotEraseAgentTask(t *testing.T) {
	body := []byte(`{"input":[{"type":"reasoning","type":"agent_message","id":"amsg_task","encrypted_content":"opaque-task","content":[{"type":"input_text","text":"Payload:"}]},{"role":"user","content":"continue"}]}`)
	out, diag := applyEncryptedRecovery(body, selectRejectedEncryptedContent(body, encryptedFailureForItem("amsg_task")))
	require.Equal(t, body, out)
	require.Equal(t, "plaintext_required", diag.Result)
	for _, body := range [][]byte{
		[]byte(`{"input":[{"type":"reasoning","encrypted_content":"first","encrypted_content":"last"},{"role":"user","content":"keep"}]}`),
	} {
		selection := selectRejectedEncryptedContent(body, []byte(`{"error":{"code":"invalid_encrypted_content","param":"input[0].encrypted_content"}}`))
		require.Contains(t, selection.digests, encryptedProtocolDigest("reasoning", "last"))
		require.NotContains(t, selection.digests, encryptedProtocolDigest("reasoning", "first"))
	}
}

func TestEncryptedRecoveryPairUsesOutboundIndices(t *testing.T) {
	raw := []byte(`{"input":[{"type":"reasoning","id":"rs_bad","encrypted_content":"bad"},{"type":"reasoning","id":"rs_good","encrypted_content":"good"}]}`)
	sent := []byte(`{"input":[{"role":"developer","content":"injected"},{"type":"reasoning","id":"rs_bad","encrypted_content":"bad"},{"type":"reasoning","id":"rs_good","encrypted_content":"good"}]}`)
	failure := []byte(`{"error":{"code":"invalid_encrypted_content","param":"input[1].encrypted_content"}}`)
	cleanRaw, rawChanged, cleanSent, sentChanged := recoverRejectedEncryptedPair(context.Background(), raw, sent, sent, failure)
	require.True(t, rawChanged)
	require.True(t, sentChanged)
	for _, body := range [][]byte{cleanRaw, cleanSent} {
		require.Contains(t, string(body), "rs_good")
		require.NotContains(t, string(body), "rs_bad")
	}
}

func TestEncryptedRecoveryStatelessAttemptCapturesFinalWireIndices(t *testing.T) {
	previous := rejectedEncryptedContent
	rejectedEncryptedContent = &encryptedContentMemory{now: time.Now}
	t.Cleanup(func() { rejectedEncryptedContent = previous })
	ctx := ensureTransportTrace(context.Background())
	account := &auth.Account{DBID: 5188, CredentialGeneration: 1}
	raw := []byte(`{"input":[{"type":"reasoning","id":"rs_bad","encrypted_content":"bad"},{"type":"reasoning","id":"rs_good","encrypted_content":"good"}]}`)
	sent := []byte(`{"input":[{"role":"developer","content":"injected"},{"type":"reasoning","id":"rs_bad","encrypted_content":"bad"},{"type":"reasoning","id":"rs_good","encrypted_content":"good"}]}`)
	failure := []byte(`{"error":{"code":"invalid_encrypted_content","param":"input[1].encrypted_content"}}`)
	_, attempt := prepareEncryptedContentAttempt(ctx, account, raw, "", nil)
	require.NotNil(t, attempt)
	require.Nil(t, attempt.memory)
	beginUpstreamTrace(ctx, account, "", false)
	resp := &http.Response{StatusCode: 400, Body: io.NopCloser(bytes.NewReader(failure))}
	attempt.observeResponse(resp, sent)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	clean, changed, _, _ := recoverRejectedEncryptedPair(ctx, raw, raw, raw, failure)
	require.True(t, changed)
	require.Contains(t, string(clean), "rs_good")
	require.NotContains(t, string(clean), "rs_bad")
	require.Empty(t, rejectedEncryptedContent.entries, "stateless callers cannot share a rejection namespace")
	bodyReader := io.NopCloser(strings.NewReader("data: {\"type\":\"response.completed\"}\n\n"))
	stream := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: bodyReader}
	attempt.observeResponse(stream, sent)
	require.True(t, stream.Body == bodyReader, "stateless success must not acquire another SSE parsing layer")
}

func TestEncryptedRecoveryDiagnosticsArePrivateAndAttemptFenced(t *testing.T) {
	ctx := ensureTransportTrace(context.Background())
	account := &auth.Account{DBID: 5151, CredentialGeneration: 1}
	body := []byte(`{"input":[{"type":"agent_message","id":"amsg_private","content":[{"type":"encrypted_content","encrypted_content":"private-cipher"}]}]}`)
	previous := rejectedEncryptedContent
	rejectedEncryptedContent = &encryptedContentMemory{now: time.Now}
	t.Cleanup(func() { rejectedEncryptedContent = previous })
	beginUpstreamTrace(ctx, account, "", false)
	_, attempt := prepareEncryptedContentAttempt(ctx, account, body, "diagnostic-child", nil)
	resp := &http.Response{StatusCode: 400, Body: io.NopCloser(bytes.NewReader(encryptedFailureForItem("amsg_private")))}
	attempt.observeResponse(resp, body)
	beginUpstreamTrace(ctx, account, "", false)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	require.Nil(t, snapshotUpstreamTrace(ctx).Transport.EncryptedRecovery, "late response cannot overwrite the new attempt")
	resetUpstreamAttemptTrace(ctx)
	_, attempt = prepareEncryptedContentAttempt(ctx, account, body, "diagnostic-child", nil)
	diagnostic := encryptedRecoverySnapshot(ctx)
	require.NotNil(t, diagnostic, "a remembered failure still needs recovery diagnostics")
	require.Equal(t, "plaintext_required", diagnostic.Result)
	raw, err := json.Marshal(diagnostic)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "private-cipher")
	require.NotContains(t, string(raw), "amsg_private")
}

func TestEncryptedMemoryAllowsTemporaryUpstreamRecovery(t *testing.T) {
	previous := rejectedEncryptedContent
	rejectedEncryptedContent = &encryptedContentMemory{now: time.Now}
	t.Cleanup(func() { rejectedEncryptedContent = previous })
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.Contains(t, string(body), "task-cipher", "a real delegated task must never become an empty header")
		calls++
		w.Header().Set("Content-Type", "application/json")
		if calls == 1 {
			w.WriteHeader(400)
			_, _ = w.Write(encryptedFailureForItem("amsg_task"))
			return
		}
		_, _ = io.WriteString(w, `{"id":"resp_recovered","status":"completed","output":[]}`)
	}))
	t.Cleanup(server.Close)
	account := &auth.Account{DBID: 5199, CredentialGeneration: 1, UpstreamType: auth.UpstreamOpenAIResponses, BaseURL: server.URL, APIKey: "test"}
	body := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"agent_message","id":"amsg_task","content":[{"type":"input_text","text":"Payload:"},{"type":"encrypted_content","encrypted_content":"task-cipher"}]}]}`)
	headers := http.Header{"Session_id": {"temporary-rejection"}}
	for _, status := range []int{400, 200} {
		resp, err := ExecuteOpenAIResponsesRequest(context.Background(), account, body, "", headers)
		require.NoError(t, err)
		require.Equal(t, status, resp.StatusCode)
		_, err = io.Copy(io.Discard, resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
	}
	require.Equal(t, 2, calls, "a remembered failure must not impose a local 30-minute rejection")
}

func BenchmarkEncryptedMemoryHealthyLongHistory(b *testing.B) {
	body := []byte(`{"input":[{"type":"reasoning","encrypted_content":"valid"},{"role":"user","content":"` + strings.Repeat("x", 1<<20) + `"}]}`)
	account := &auth.Account{DBID: 515151, CredentialGeneration: 1}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, _ := prepareEncryptedContentAttempt(context.Background(), account, body, "healthy-benchmark", nil)
		if &out[0] != &body[0] {
			b.Fatal("healthy history copied")
		}
	}
}

func BenchmarkEncryptedMemoryRejectedLongHistory(b *testing.B) {
	previous := rejectedEncryptedContent
	rejectedEncryptedContent = &encryptedContentMemory{now: time.Now}
	b.Cleanup(func() { rejectedEncryptedContent = previous })
	body := []byte(`{"input":[{"type":"reasoning","encrypted_content":"bad"},{"role":"user","content":"` + strings.Repeat("x", 1<<20) + `"}]}`)
	account := &auth.Account{DBID: 515151, CredentialGeneration: 1}
	_, attempt := prepareEncryptedContentAttempt(context.Background(), account, body, "rejected-benchmark", nil)
	resp := &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader(`{"error":{"code":"invalid_encrypted_content"}}`))}
	attempt.observeResponse(resp, body)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, _ := prepareEncryptedContentAttempt(context.Background(), account, body, "rejected-benchmark", nil)
		if len(out) >= len(body) {
			b.Fatal("rejected history was not removed")
		}
	}
}

func TestPreservedEncryptedRejectionOnlyRecordsWireEvidence(t *testing.T) {
	ctx := context.WithValue(ensureTransportTrace(t.Context()), encryptedInputPolicyKey{}, encryptedInputPolicy{enabled: true})
	beginUpstreamTrace(ctx, &auth.Account{DBID: 1}, "", false)
	body := []byte(`{"input":[{"type":"compaction","id":"cmp_original","encrypted_content":"opaque-private-fixture","extension":9007199254740993}]}`)
	original := bytes.Clone(body)
	recordPreservedEncryptedRejection(ctx, body, encryptedFailureForItem("cmp_original"))
	d := encryptedRecoverySnapshot(ctx)
	require.NotNil(t, d)
	require.Equal(t, "preserved_rejection", d.Result)
	require.Equal(t, "compaction", d.ItemType)
	require.Equal(t, 1, d.Matched)
	require.Zero(t, d.Removed)
	j, err := json.Marshal(d)
	require.NoError(t, err)
	require.NotContains(t, string(j), "cmp_original")
	require.NotContains(t, string(j), "opaque-private-fixture")
	require.Nil(t, upstreamTraceFromContext(ctx).current.encryptedRecovery)
	require.Equal(t, original, body)
}
