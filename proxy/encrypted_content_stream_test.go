package proxy

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestEncryptedRecoverySpecificContentPartDoesNotRejectSibling(t *testing.T) {
	portable := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte("calculate 1+1"))
	body := []byte(`{"input":[{"type":"agent_message","id":"amsg_task","content":[{"type":"encrypted_content","encrypted_content":"` + portable + `"},{"type":"encrypted_content","encrypted_content":"valid-sibling"}]}]}`)
	failure := []byte(`{"error":{"code":"invalid_encrypted_content","param":"input[0].content[0].encrypted_content"}}`)
	out, diagnostic := applyEncryptedRecovery(body, selectRejectedEncryptedContent(body, failure))
	require.Equal(t, "recovered", diagnostic.Result)
	require.Contains(t, string(out), "calculate 1+1")
	require.Contains(t, string(out), "valid-sibling")
}

func TestEncryptedMemorySpecificTerminalErrorWinsGenericError(t *testing.T) {
	previous := rejectedEncryptedContent
	rejectedEncryptedContent = &encryptedContentMemory{now: time.Now}
	t.Cleanup(func() { rejectedEncryptedContent = previous })
	a := &auth.Account{DBID: 5171, CredentialGeneration: 1}
	body := []byte(`{"stream":true,"input":[{"type":"reasoning","id":"good","encrypted_content":"good-cipher"},{"type":"reasoning","id":"bad","encrypted_content":"bad-cipher"}]}`)
	_, attempt := prepareEncryptedContentAttempt(context.Background(), a, body, "review-session", nil)
	wire := "data: {\"type\":\"error\",\"error\":{\"code\":\"invalid_encrypted_content\"}}\n\n" +
		"data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"invalid_encrypted_content\",\"item_id\":\"bad\"}}}\n\n"
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(wire))}
	attempt.observeResponse(resp, body)
	_, err := io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	out, _ := prepareEncryptedContentAttempt(context.Background(), a, body, "review-session", nil)
	require.Contains(t, string(out), "good-cipher")
	require.NotContains(t, string(out), "bad-cipher")
}

func TestEncryptedMemorySuccessDoesNotRememberProvisionalError(t *testing.T) {
	previous := rejectedEncryptedContent
	rejectedEncryptedContent = &encryptedContentMemory{now: time.Now}
	t.Cleanup(func() { rejectedEncryptedContent = previous })
	a := &auth.Account{DBID: 5172, CredentialGeneration: 1}
	body := []byte(`{"stream":true,"input":[{"type":"reasoning","encrypted_content":"valid-history"}]}`)
	_, attempt := prepareEncryptedContentAttempt(context.Background(), a, body, "success-session", nil)
	wire := "data: {\"type\":\"error\",\"error\":{\"code\":\"invalid_encrypted_content\"}}\n\n" +
		"data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(wire))}
	attempt.observeResponse(resp, body)
	out, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, wire, string(out))
	require.NoError(t, resp.Body.Close())
	require.Empty(t, rejectedEncryptedContent.entries)
	clean, _ := prepareEncryptedContentAttempt(context.Background(), a, body, "success-session", nil)
	require.Equal(t, body, clean)
}

func TestEncryptedMemoryTerminalCommitsBeforeConsumerStops(t *testing.T) {
	previous := rejectedEncryptedContent
	rejectedEncryptedContent = &encryptedContentMemory{now: time.Now}
	t.Cleanup(func() { rejectedEncryptedContent = previous })
	a := &auth.Account{DBID: 5173, CredentialGeneration: 1}
	body := []byte(`{"stream":true,"input":[{"type":"reasoning","id":"bad","encrypted_content":"bad-cipher"}]}`)
	_, attempt := prepareEncryptedContentAttempt(context.Background(), a, body, "terminal-session", nil)
	wire := "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"invalid_encrypted_content\",\"item_id\":\"bad\"}}}\n\n"
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(wire))}
	attempt.observeResponse(resp, body)
	buf := make([]byte, len(wire))
	n, err := resp.Body.Read(buf)
	require.NoError(t, err)
	require.Equal(t, len(wire), n)
	clean, _ := prepareEncryptedContentAttempt(context.Background(), a, body, "terminal-session", nil)
	require.NotContains(t, string(clean), "bad-cipher", "terminal processing may stop before EOF or Close")
	require.NoError(t, resp.Body.Close())
	require.NoError(t, resp.Body.Close())
}

func TestEncryptedRecoveryNestedParameterEvidence(t *testing.T) {
	body := []byte(`{"input":[{"type":"agent_message","id":"a","encrypted_content":"direct","content":[{"type":"encrypted_content","encrypted_content":"first"},{"type":"encrypted_content","encrypted_content":"second"}]}]}`)
	for _, test := range []struct{ path, id, want string }{
		{"input[0].content[1].encrypted_content", "", "second"},
		{"input.0.content.0.encrypted_content", "a", "first"},
		{"input[0].encrypted_content", "a", "direct"},
		{"input[0].content[9].encrypted_content", "", ""},
		{"input[1].content[0].encrypted_content", "a", ""},
	} {
		failure := []byte(`{"error":{"code":"invalid_encrypted_content","item_id":"` + test.id + `","param":"` + test.path + `"}}`)
		s := selectRejectedEncryptedContent(body, failure)
		if test.want == "" {
			require.Empty(t, s.digests, test.path)
			continue
		}
		require.Len(t, s.digests, 1, test.path)
		require.Contains(t, s.digests, encryptedProtocolDigest("agent_message", test.want))
	}
}
