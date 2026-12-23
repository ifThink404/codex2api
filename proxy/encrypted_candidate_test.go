package proxy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestProtectedEncryptedCandidateUsesOnlySafeNegatives(t *testing.T) {
	text := strings.Repeat("ordinary line ", 512)
	for _, tc := range []struct {
		name, shape string
		protected   bool
	}{
		{"plain", `{"type":"function_call_output","output":%q}`, false},
		{"escaped_type", `{"ty\u0070e":"reasoning","encrypted_content":%q}`, true},
		{"prefix_escape", `{"type":"reasoning","\u0065ncrypted_content":%q}`, true},
		{"suffix_escape", `{"type":"reasoning","encryp\u0074ed_content":%q}`, true},
		{"tool_array", `{"type":"function_call_output","output":[{"type":"encrypted_content","encr\u0079pted_content":%q}]}`, true},
		{"raw_args", `{"type":"function_call","encrypted_function_args":[%q]}`, true},
		{"escaped_args", `{"type":"custom_tool_call","encrypted\u005ffunction_args":[%q]}`, true},
		{"other", `{"type":"function_call_output","output":{"encrypted_content":%q}}`, false},
		{"agent", `{"type":"agent_message","content":[{"type":"encrypted_content","encrypted_content":%q}]}`, true},
		{"empty", `{"type":"agent_message","text":%q,"encrypted_content":""}`, false},
		{"empty_list", `{"type":"custom_tool_call","arguments":%q,"encrypted_function_args":[]}`, false},
		{"nested", `{"type":"message","role":"user","encrypted_content":%q}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, pad := range []string{"x", text} {
				raw := json.RawMessage(fmt.Sprintf(tc.shape, pad))
				if !json.Valid(raw) || protectedEncryptedItem(raw) != tc.protected {
					t.Fatalf("unexpected classification, size %d", len(raw))
				}
				expected := []json.RawMessage(nil)
				if tc.protected {
					expected = []json.RawMessage{raw}
				}
				if err := checkEncryptedHistory(expected, []json.RawMessage{raw}); err != nil {
					t.Fatal(err)
				}
				if tc.protected && checkEncryptedHistory(expected, nil) == nil {
					t.Fatal("removed protected history was accepted")
				}
			}
		})
	}
}
