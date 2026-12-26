package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const preserveStripBody = `{"model":"gpt-6-astra","store":false,"large":9007199254740993123,"input":[{"type":"reasoning","id":"rs_good","encrypted_content":"good-cipher"},{"type":"reasoning","id":"rs_bad","encrypted_content":"bad-cipher"},{"role":"user","content":"answer"}]}`

func newPreserveRecoveryContext(t *testing.T, body string, diagnostics *usageRequestDiagnostics) *gin.Context {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
	attachUpstreamTrace(c, nil)
	if diagnostics != nil {
		c.Set(usageRequestDiagnosticsContextKey, diagnostics)
	}
	bindEncryptedInputPolicy(c, []byte(body))
	return c
}

func TestPreserveSameAccountStripsSingleNamedReasoning(t *testing.T) {
	setCipherPolicy(t, true)
	c := newPreserveRecoveryContext(t, preserveStripBody, &usageRequestDiagnostics{ObservedRootAccountID: 7, RootAccountID: 7})
	account := &auth.Account{DBID: 7}
	raw := []byte(preserveStripBody)
	rawNext, rawChanged, preparedNext, preparedChanged := recoverPreservedSameAccountReasoning(c, account, raw, raw, raw, encryptedFailureForItem("rs_bad"))
	require.True(t, rawChanged)
	require.True(t, preparedChanged)
	require.Contains(t, string(preparedNext), "rs_good")
	require.NotContains(t, string(preparedNext), "rs_bad")
	require.NotContains(t, string(preparedNext), "bad-cipher")
	require.Contains(t, string(preparedNext), "9007199254740993123", "large integers must keep exact precision")
	require.Contains(t, string(preparedNext), "answer")
	require.Equal(t, gjson.False, gjson.GetBytes(preparedNext, "store").Type, "store=false semantics must be preserved")
	require.Len(t, gjson.GetBytes(preparedNext, "input").Array(), 2)
	require.Equal(t, rawNext, preparedNext)

	d := encryptedRecoverySnapshot(c.Request.Context())
	require.NotNil(t, d)
	require.Equal(t, "recovered", d.Result)
	require.Equal(t, "same_account_strip", d.Mode)
	require.Equal(t, "same_account", d.AccountMatch)
	require.Equal(t, "reasoning", d.ItemType)
	require.Equal(t, 1, d.Removed)
	require.Zero(t, d.Blocked)
	encoded, err := json.Marshal(d)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "rs_bad")
	require.NotContains(t, string(encoded), "bad-cipher")

	// The single authorized strip must pass outbound history verification,
	// while any other protected-item mutation still fails closed.
	require.NoError(t, checkRequestEncryptedHistory(c.Request.Context(), preparedNext, false))
	tampered, err := sjson.SetBytes(preparedNext, "input.0.encrypted_content", "tampered")
	require.NoError(t, err)
	require.Error(t, checkRequestEncryptedHistory(c.Request.Context(), tampered, false))
}

func TestPreserveSameAccountStripByInputPath(t *testing.T) {
	setCipherPolicy(t, true)
	c := newPreserveRecoveryContext(t, preserveStripBody, &usageRequestDiagnostics{ObservedRootAccountID: 7, RootAccountID: 7})
	failure := []byte(`{"error":{"code":"invalid_encrypted_content","param":"input[1].encrypted_content"}}`)
	raw := []byte(preserveStripBody)
	_, _, preparedNext, changed := recoverPreservedSameAccountReasoning(c, &auth.Account{DBID: 7}, raw, raw, raw, failure)
	require.True(t, changed)
	require.Contains(t, string(preparedNext), "rs_good")
	require.NotContains(t, string(preparedNext), "rs_bad")
	require.Equal(t, "same_account_strip", encryptedRecoverySnapshot(c.Request.Context()).Mode)
}

func TestPreserveCrossAccountKeepsStrictPreserve(t *testing.T) {
	for _, tc := range []struct {
		name        string
		diagnostics *usageRequestDiagnostics
		accountID   int64
		wantMatch   string
	}{
		{"cross_account", &usageRequestDiagnostics{ObservedRootAccountID: 7, RootAccountID: 7}, 9, "cross_account"},
		{"capacity_overflow", &usageRequestDiagnostics{ObservedRootAccountID: 9, RootAccountID: 9, PreservedAccountID: 7}, 9, "capacity_overflow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setCipherPolicy(t, true)
			c := newPreserveRecoveryContext(t, preserveStripBody, tc.diagnostics)
			raw := []byte(preserveStripBody)
			original := bytes.Clone(raw)
			_, rawChanged, _, preparedChanged := recoverPreservedSameAccountReasoning(c, &auth.Account{DBID: tc.accountID}, raw, raw, raw, encryptedFailureForItem("rs_bad"))
			require.False(t, rawChanged)
			require.False(t, preparedChanged)
			require.Equal(t, original, raw)
			d := encryptedRecoverySnapshot(c.Request.Context())
			require.NotNil(t, d)
			require.Equal(t, "preserved_rejection", d.Result)
			require.Equal(t, tc.wantMatch, d.AccountMatch)
			require.Zero(t, d.Removed)
			require.Empty(t, d.Mode)
			// Strict preserve expectation must remain untouched.
			require.Error(t, checkRequestEncryptedHistory(c.Request.Context(), []byte(`{"input":[{"type":"reasoning","id":"rs_good","encrypted_content":"good-cipher"}]}`), false))
		})
	}
}

func TestPreserveSameAccountRefusesUnsafeSelections(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		failure []byte
	}{
		{"opaque_without_target", preserveStripBody, []byte(`{"error":{"code":"invalid_encrypted_content","message":"Encrypted content could not be decrypted or parsed."}}`)},
		{"unknown_item_id", preserveStripBody, encryptedFailureForItem("rs_absent")},
		{"agent_message_task", `{"input":[{"type":"agent_message","id":"amsg_task","content":[{"type":"input_text","text":"Payload:\n"},{"type":"encrypted_content","encrypted_content":"task-cipher"}]},{"role":"user","content":"continue"}]}`, encryptedFailureForItem("amsg_task")},
		{"compaction_item", `{"input":[{"type":"compaction","id":"cmp_1","encrypted_content":"cmp-cipher"},{"role":"user","content":"continue"}]}`, encryptedFailureForItem("cmp_1")},
		{"only_item_would_empty_input", `{"input":[{"type":"reasoning","id":"rs_bad","encrypted_content":"bad-cipher"}]}`, encryptedFailureForItem("rs_bad")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setCipherPolicy(t, true)
			c := newPreserveRecoveryContext(t, tc.body, &usageRequestDiagnostics{ObservedRootAccountID: 7, RootAccountID: 7})
			raw := []byte(tc.body)
			original := bytes.Clone(raw)
			_, rawChanged, _, preparedChanged := recoverPreservedSameAccountReasoning(c, &auth.Account{DBID: 7}, raw, raw, raw, tc.failure)
			require.False(t, rawChanged)
			require.False(t, preparedChanged)
			require.Equal(t, original, raw)
			d := encryptedRecoverySnapshot(c.Request.Context())
			require.NotNil(t, d)
			require.Equal(t, "preserved_rejection", d.Result)
			require.Equal(t, "same_account", d.AccountMatch)
		})
	}
}

func TestPreserveSameAccountEndToEndRetriesOnceOnSameAccount(t *testing.T) {
	for _, secondSucceeds := range []bool{true, false} {
		name := "recovers"
		if !secondSucceeds {
			name = "retries_exactly_once"
		}
		t.Run(name, func(t *testing.T) {
			setCipherPolicy(t, true)
			var bodies [][]byte
			var owners []string
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				bodies = append(bodies, body)
				owners = append(owners, r.Header.Get("Authorization"))
				w.Header().Set("Content-Type", "application/json")
				if len(bodies) == 1 || !secondSucceeds {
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
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-4.1-direct","store":false,"input":[{"type":"reasoning","id":"rs_good","encrypted_content":"good"},{"type":"reasoning","id":"rs_bad","encrypted_content":"bad"},{"role":"user","content":"answer"}],"stream":false}`))
			h.Responses(c)
			require.Len(t, bodies, 2, "preserve recovery must retry at most once")
			require.Equal(t, owners[0], owners[1], "preserve recovery must stay on the rejecting account")
			require.Contains(t, string(bodies[0]), "rs_bad")
			require.Contains(t, string(bodies[1]), "rs_good")
			require.NotContains(t, string(bodies[1]), "rs_bad")
			require.Equal(t, gjson.False, gjson.GetBytes(bodies[1], "store").Type)
			if secondSucceeds {
				require.Equal(t, 200, w.Code, w.Body.String())
			} else {
				require.Equal(t, 400, w.Code, w.Body.String())
			}
		})
	}
}

func BenchmarkPreserveSameAccountRecovery(b *testing.B) {
	old := CurrentRuntimeSettings()
	ApplyRuntimeSettings(DefaultRuntimeSettings())
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexSessionFailoverPreserveInput = true
		return s
	})
	b.Cleanup(func() { ApplyRuntimeSettings(old) })
	body := []byte(`{"model":"gpt-6-astra","store":false,"input":[{"type":"reasoning","id":"rs_bad","encrypted_content":"bad"},{"role":"user","content":"` + strings.Repeat("x", 1<<20) + `"}]}`)
	failure := encryptedFailureForItem("rs_bad")
	gin.SetMode(gin.TestMode)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		attachUpstreamTrace(c, nil)
		c.Set(usageRequestDiagnosticsContextKey, &usageRequestDiagnostics{ObservedRootAccountID: 7, RootAccountID: 7})
		bindEncryptedInputPolicy(c, body)
		b.StartTimer()
		_, _, next, changed := recoverPreservedSameAccountReasoning(c, &auth.Account{DBID: 7}, body, body, body, failure)
		if !changed || bytes.Contains(next, []byte("rs_bad")) {
			b.Fatal("same-account reasoning strip did not apply")
		}
	}
}
