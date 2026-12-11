package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const cipherReplayFixture = `[{"type":"reasoning","id":"rs_opaque","status":"completed","encrypted_content":"issuer-reasoning","summary":[],"vendor_integer":9007199254740993123},{"type":"compaction","id":"cmp_opaque","encrypted_content":"issuer-compaction"},{"type":"agent_message","author":"/root","recipient":"/root/task","content":[{"type":"encrypted_content","encrypted_content":"issuer-message"}]},{"type":"function_call","id":"fc_old","call_id":"call_paired","name":"work","arguments":"{\"message\":\"issuer-argument\"}","encrypted_function_args":["message"]},{"type":"function_call_output","id":"result_old","call_id":"call_paired","output":[{"type":"input_text","text":"readable"},{"type":"encrypted_content","encrypted_content":"issuer-tool"}]},{"role":"user","content":"continue"}]`

// On SW the agent payload must be recoverable as user text. All other
// issuer-bound protocol items in this mixed fixture must survive byte-for-byte.
func swCipherReplayFixture() string {
	token := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte("recoverable test task"))
	return strings.Replace(cipherReplayFixture, "issuer-message", token, 1)
}

func requireSWCipherReplay(t *testing.T, wire []byte) {
	t.Helper()
	var items []json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(swCipherReplayFixture()), &items))
	preserved := append(append([]json.RawMessage{}, items[:2]...), items[3:]...)
	expected := encryptedHistoryItems(preserved)
	require.Len(t, expected, 4)
	require.NoError(t, checkEncryptedHistory(expected, inputArrayItems(wire)))
	require.Equal(t, "user", gjson.GetBytes(wire, "input.2.role").Str)
	require.Equal(t, "recoverable test task", gjson.GetBytes(wire, "input.2.content.0.text").Str)
}

func setCipherPolicy(t *testing.T, enabled bool) {
	t.Helper()
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexSessionFailoverPreserveInput = enabled
		s.SIWCReadableToolResults = true
		return s
	})
}

func TestEncryptedInputSWIngress(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			h, _, a, up := siwcTestHandler(t)
			a.SIWCTransport = transport
			setCipherPolicy(t, true)
			body := []byte(`{"model":"gpt-6-astra","stream":true,"input":` + swCipherReplayFixture() + `}`)
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Set(contextAPIKeyID, int64(7))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
			c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(string(body)))
			h.Responses(c)
			require.Equal(t, 200, w.Code, w.Body.String())
			require.Contains(t, w.Body.String(), "response.completed")
			require.Len(t, up.snapshot(), 1)
			requireSWCipherReplay(t, up.snapshot()[0].Body)
		})
	}
}

func TestEncryptedInputCacheAccountSwitch(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, change := range []string{"account", "registration"} {
			for _, enabled := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/%t", transport, change, enabled), func(t *testing.T) {
					e, a, up := siwcTestRuntime(t)
					a.SIWCTransport = transport
					setCipherPolicy(t, true)
					e.credentials = func(_ context.Context, selected *auth.Account, _ string) (*auth.SIWCCredentials, int64, error) {
						return &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_test", Subject: fmt.Sprint(selected.ID()) + selected.SIWCRegistrationID, AccessToken: "test-token", Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}, 1, nil
					}
					ctx := ensureTransportTrace(t.Context())
					v, _, err := e.credentials(ctx, a, "")
					require.NoError(t, err)
					var items []json.RawMessage
					fixture := cipherReplayFixture
					if enabled {
						fixture = swCipherReplayFixture()
					}
					require.NoError(t, json.Unmarshal([]byte(fixture), &items))
					_, _, err = siwcCacheCompleted(ctx, t.Name(), a.ID(), v.OwnerID(), items, siwcHistoryTestEvent("cipher-seed"), nil)
					require.NoError(t, err)
					if change == "account" {
						a.DBID++
					} else {
						a.SIWCRegistrationID = "new-registration"
					}
					setCipherPolicy(t, enabled)
					body := []byte(`{"model":"gpt-6-astra","stream":true,"previous_response_id":"cipher-seed","input":"next"}`)
					resp, err := e.execute(ctx, a, body, "proxy-a", t.Name(), "session")
					require.NoError(t, err)
					reply, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					require.NoError(t, err)
					require.Contains(t, string(reply), "response.completed")
					require.Len(t, up.snapshot(), 1)
					wire := up.snapshot()[0].Body
					require.False(t, gjson.GetBytes(wire, "previous_response_id").Exists())
					require.Contains(t, string(wire), "next")
					if enabled {
						requireSWCipherReplay(t, wire)
					} else {
						require.NotContains(t, string(wire), "issuer-reasoning")
						require.NotContains(t, string(wire), "issuer-compaction")
						require.NotContains(t, string(wire), "issuer-tool")
						require.NotContains(t, string(wire), "issuer-message")
					}
				})
			}
		}
	}
}

func TestEncryptedInputNativePreparation(t *testing.T) {
	setCipherPolicy(t, true)
	body := []byte(`{"model":"gpt-6-astra","input":` + cipherReplayFixture + `}`)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	bindEncryptedInputPolicy(c, body)
	prepared := prepareResponsesBodyForOwnerDecoded(body, "", nil, false, true)
	require.NoError(t, ValidateSessionOutboundRequest(c.Request.Context(), nil, prepared.Body))
	mutated, err := sjson.DeleteBytes(prepared.Body, "input.0.id")
	require.NoError(t, err)
	require.Error(t, ValidateSessionOutboundRequest(c.Request.Context(), nil, mutated))
}

func TestEncryptedInputPolicyBoundToEachFrame(t *testing.T) {
	body := []byte(`{"input":[{"type":"reasoning","id":"r","encrypted_content":"opaque"}]}`)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("GET", "/v1/responses", nil)
	setCipherPolicy(t, true)
	bindEncryptedInputPolicy(c, body)
	first := c.Request.Context()
	setCipherPolicy(t, false)
	bindEncryptedInputPolicy(c, body)
	require.True(t, preserveEncryptedItems(first))
	require.False(t, preserveEncryptedItems(c.Request.Context()))
	require.False(t, protectedEncryptedItem(json.RawMessage(`{"type":"function_call_output","output":{"encrypted_content":"business value"}}`)))
	require.False(t, protectedEncryptedItem(json.RawMessage(`{"type":"compaction","encrypted_content":"c2c:v1:bad"}`)))
}

func TestEncryptedInputRefusesUnverifiedReplay(t *testing.T) {
	setCipherPolicy(t, false)
	ctx := t.Context()
	id := "prior-" + NewUpstreamSessionUUID()
	owner := t.Name()
	items := []json.RawMessage{json.RawMessage(`{"type":"reasoning","id":"r","encrypted_content":"old"}`)}
	meta, err := json.Marshal(siwcHistoryMetadata{Type: siwcHistoryMetadataType, AccountID: 72, CredentialOwner: "issuer"})
	require.NoError(t, err)
	setSIWCHistory(ctx, siwcHistoryOwner(owner), id, append([]json.RawMessage{meta}, items...))
	setCipherPolicy(t, true)
	body := []byte(fmt.Sprintf(`{"previous_response_id":%q,"input":"next"}`, id))
	for _, caller := range []string{owner, "other-caller"} {
		_, _, _, _, _, err := siwcExpandHistory(ctx, caller, body, 73, "target")
		require.Error(t, err)
	}
	newID := "protected-" + NewUpstreamSessionUUID()
	output := []json.RawMessage{json.RawMessage(`{"type":"reasoning","id":"generated","encrypted_content":"native-cipher"}`)}
	event, _ := json.Marshal(map[string]any{"type": "response.completed", "response": map[string]any{"id": newID, "output": []any{}}})
	cacheCompleteEncryptedReplay(owner, `[{"role":"user","content":"original"}]`, event, output)
	got := getCompleteEncryptedReplay(owner, newID)
	require.Equal(t, responseCacheLookupHit, got.Kind)
	require.Len(t, got.Items, 2)
	require.Equal(t, output[0], got.Items[1])
	require.NotEqual(t, responseCacheLookupHit, getCompleteEncryptedReplay("other-caller", newID).Kind)
	require.NotEqual(t, responseCacheLookupHit, getResponseCacheForReplay(owner, newID).Kind)
}

func TestEncryptedInputInvalidCheckpointInRelaxedMode(t *testing.T) {
	h, _, _, up := siwcTestHandler(t)
	compactionRecoverySettings(t, true)
	setCipherPolicy(t, true)
	token, err := h.db.SealGatewayCompactionSummary(responseCacheOwner(8), "private test summary")
	require.NoError(t, err)
	body, err := sjson.SetBytes([]byte(`{"model":"gpt-6-astra","input":[{"type":"compaction"},{"role":"user","content":"continue"}]}`), "input.0.encrypted_content", token)
	require.NoError(t, err)
	status, reply := sendEncryptedSWTurn(h, body)
	require.Equal(t, 400, status)
	require.Equal(t, "invalid_compaction_state", gjson.GetBytes(reply, "error.code").Str)
	require.Empty(t, up.snapshot())
}

func TestEncryptedInputExplicitServerRejectionStopsRetry(t *testing.T) {
	setCipherPolicy(t, true)
	h := new(Handler)
	resp := &http.Response{StatusCode: 502, Request: httptest.NewRequest("POST", "/v1/responses", nil)}
	body := []byte(`{"error":{"code":"invalid_encrypted_content","message":"Encrypted content could not be verified."}}`)
	general, rate := 0, 0
	retry, disposition, kind := h.assessUpstreamHTTPFailure(nil, resp, body, "gpt-6-astra", &general, &rate, 3, 3, true, database.ContinuousRetryPolicy{})
	require.False(t, retry)
	require.False(t, disposition.reportAccount)
	require.Zero(t, general)
	require.Equal(t, "encrypted_context", kind)
}

func sendEncryptedSWTurn(h *Handler, body []byte) (int, []byte) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(string(body)))
	c.Request.Header.Set("Authorization", "Bearer sk-siwc-test-7")
	h.Responses(c)

	return w.Code, w.Body.Bytes()
}

func TestEncryptedInputSWHandlerFailover(t *testing.T) {
	h, _, a, up := siwcTestHandler(t)
	a.SIWCTransport = "http"
	a.GroupIDs = []int64{10}
	setCipherPolicy(t, true)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexSessionFailoverEnabled = true; return s })
	body := []byte(`{"model":"gpt-6-astra","stream":false,"input":` + swCipherReplayFixture() + `}`)
	status, reply := sendEncryptedSWTurn(h, body)
	require.Equal(t, 200, status, string(reply))
	id := gjson.GetBytes(reply, "id").Str
	require.NotEmpty(t, id)
	b := &auth.Account{DBID: a.DBID + 1, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, SIWCRegistrationID: "second-registration", SIWCTransport: "http", Models: []string{"gpt-6-astra"}, SIWCAccessToken: "mock-token", SIWCExpiresAt: time.Now().Add(time.Hour), Status: auth.StatusReady}
	b.GroupIDs = []int64{10}
	h.store.AddAccount(b)
	atomic.StoreInt32(&a.Disabled, 1)
	next, _ := json.Marshal(map[string]any{"model": "gpt-6-astra", "previous_response_id": id, "input": "next"})
	status, reply = sendEncryptedSWTurn(h, next)
	require.Equal(t, 200, status, string(reply))
	require.Len(t, up.snapshot(), 2)
	wire := up.snapshot()[1].Body
	requireSWCipherReplay(t, wire)
	require.False(t, gjson.GetBytes(wire, "previous_response_id").Exists())
}
