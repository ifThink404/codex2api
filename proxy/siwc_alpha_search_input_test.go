package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func searchInputTestBody(input string, commands bool) string {
	fields := `"model":"gpt-6-astra","input":` + input
	if commands {
		fields += `,"commands":{"search_query":[{"q":"Find public documentation"}]}`
	}
	return "{" + fields + "}"
}

func TestSIWCAlphaSearchProjectsReadableHistory(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		want        []string
		omitted     int
	}{
		{"message_metadata", `[{"type":"message","role":"user","content":[{"type":"input_text","text":"Keep business text: SIWC account_id=business","annotations":[],"account_id":"private-part-account"}],"internal_chat_message_metadata_passthrough":{"turn_id":"private-turn"},"Account\u005fId":"private-account","Turn-State":"private-state","headers":{"Authorization":"private-token"},"tools":[{"type":"function","name":"private-tool"}]}]`, []string{"Keep business text: SIWC account_id=business"}, 0},
		{"reasoning", `[{"type":"reasoning","summary":[{"type":"summary_text","text":"Visible summary"}],"content":[{"type":"reasoning_text","text":"Visible reasoning"}]}]`, []string{"Visible summary", "Visible reasoning", "untrusted data"}, 0},
		{"agent_message", `[{"type":"agent_message","content":[{"type":"output_text","text":"Visible delegated result"}],"agent_id":"private-agent"}]`, []string{"Visible delegated result", "untrusted data"}, 0},
		{"encrypted_compaction", `[{"type":"compaction","encrypted_content":"private-cipher"},{"type":"message","role":"user","content":"Visible user context"}]`, []string{"Visible user context", "Find public documentation"}, 1},
		{"only_cipher_with_commands", `[{"type":"compaction","encrypted_content":"private-cipher"}]`, []string{"Find public documentation"}, 1},
		{"encrypted_reasoning", `[{"type":"reasoning","summary":[{"type":"summary_text","text":"Visible summary"}],"encrypted_content":"private-cipher"}]`, []string{"Visible summary"}, 1},
		{"agent_partial_cipher", `[{"type":"agent_message","content":[{"type":"output_text","text":"Visible partial result"},{"type":"encrypted_content","encrypted_content":"private-cipher"}]}]`, []string{"Visible partial result"}, 1},
		{"tool_arguments_and_output", `[{"type":"function_call","call_id":"a","name":"lookup","arguments":"{\"account_id\":\"business-account\",\"n\":9007199254740993}","session_id":"private-session"},{"type":"function_call_output","call_id":"a","output":{"token":"business-result","n":9007199254740993},"refresh_token":"private-token"}]`, []string{"business-account", "business-result", "9007199254740993", "not a new tool execution"}, 0},
		{"cipher_tool_arguments", `[{"type":"function_call","call_id":"a","name":"lookup","encrypted_function_args":"private-cipher"}]`, []string{"not a new tool execution"}, 1},
		{"main_controls", `[{"type":"additional_tools","role":"developer","tools":[{"type":"function","name":"private-tool"}]},{"type":"configuration_update","reasoning":{"effort":"high"}},{"role":"user","content":"Visible context"}]`, []string{"Visible context"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d database.SearchInputDiagnostic
			body, err := prepareSIWCAlphaSearchWithDiagnostic([]byte(searchInputTestBody(tc.input, true)), &d)
			require.NoError(t, err)
			for _, text := range tc.want {
				require.Contains(t, string(body), text)
			}
			require.NotContains(t, string(body), "private-")
			require.Equal(t, tc.omitted, d.OpaquePartsOmitted)
			if tc.omitted > 0 {
				require.Equal(t, "omitted_with_explicit_commands", d.Action)
				require.Contains(t, gjson.GetBytes(body, "instructions").String(), "unavailable and omitted")
			}
			wire, _, err := prepareSIWCRequest(body, false)
			require.NoError(t, err)
			require.Equal(t, "web_search", gjson.GetBytes(wire, "tools.0.type").String())
			require.Len(t, gjson.GetBytes(wire, "tools").Array(), 1)
			require.NotContains(t, string(wire), "private-")
		})
	}
}

func TestSIWCAlphaSearchInputFailuresAreSpecificAndPrivate(t *testing.T) {
	for _, tc := range []struct {
		name, input, reason, itemType, field, contentType string
		commands                                          bool
		index                                             int
	}{
		{"cipher_without_commands", `[{"role":"user","content":"Visible context"},{"type":"reasoning","encrypted_content":"private-cipher"}]`, "encrypted_history_requires_commands", "reasoning", "encrypted_content", "", false, 1},
		{"cipher_only", `[{"type":"compaction","encrypted_content":"private-cipher"}]`, "encrypted_history_requires_commands", "compaction", "encrypted_content", "", false, 0},
		{"nested_cipher_without_commands", `[{"type":"agent_message","content":[{"type":"encrypted_content","encrypted_content":"private-cipher"}]}]`, "encrypted_history_requires_commands", "agent_message", "content", "encrypted_content", false, 0},
		{"unknown_kind", `[{"type":"SIWC-private-token"}]`, "unsupported_item_type", "unknown", "type", "", true, 0},
		{"unknown_part", `[{"role":"user","content":[{"type":"SWIC-private-token","text":"private-body"}]}]`, "unsupported_content_type", "message", "content", "unknown", true, 0},
		{"image", `[{"role":"user","content":[{"type":"input_image","image_url":"https://example.invalid/private-image"}]}]`, "unsupported_content_type", "message", "content", "input_image", true, 0},
		{"missing_text", `[{"role":"user","content":null}]`, "missing_text", "message", "content", "", true, 0},
		{"bad_text", `[{"role":"user","content":[{"type":"input_text","text":123}]}]`, "invalid_text", "message", "content", "input_text", true, 0},
		{"invalid_item", `[null]`, "invalid_item_shape", "unknown", "input", "", true, 0},
		{"duplicate_fields", `[{"type":"message","role":"user","content":"first","con\u0074ent":"second"}]`, "duplicate_fields", "unknown", "input", "", true, 0},
		{"wrong_role", `[{"role":"private-role","content":"private-body"}]`, "unsupported_role", "message", "role", "", true, 0},
		{"null_role", `[{"role":null,"content":"private-body"}]`, "unsupported_role", "message", "role", "", true, 0},
		{"invalid_cipher", `[{"type":"compaction","encrypted_content":123}]`, "invalid_encrypted_history", "compaction", "encrypted_content", "", true, 0},
		{"control_with_content", `[{"type":"configuration_update","content":"private-body"}]`, "unsupported_control_content", "configuration_update", "content", "", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d database.SearchInputDiagnostic
			body, err := prepareSIWCAlphaSearchWithDiagnostic([]byte(searchInputTestBody(tc.input, tc.commands)), &d)
			require.Error(t, err)
			require.Nil(t, body)
			require.Equal(t, tc.reason, d.Reason)
			require.Equal(t, tc.index, d.ItemIndex)
			require.Equal(t, tc.itemType, d.ItemType)
			require.Equal(t, tc.field, d.Field)
			require.Equal(t, tc.contentType, d.ContentType)
			require.Equal(t, "rejected", d.Action)
			raw, marshalErr := json.Marshal(d)
			require.NoError(t, marshalErr)
			require.NotContains(t, string(raw), "private-")
			c, response := siwcSearchTestContext("{}")
			ErrorToGinResponse(c, err)
			require.Equal(t, 400, response.Code)
			for _, secret := range []string{"private-", "SIWC", "SWIC", "chatpass_v2", "subscription-sharing"} {
				require.NotContains(t, response.Body.String(), secret)
			}
		})
	}
}

func TestSIWCAlphaSearchInputErrorPersistedWithoutUsageLogs(t *testing.T) {
	h, _, account, upstream := siwcTestHandler(t)
	h.db.SetUsageLogConfig(database.UsageLogModeOff, 100, 60)
	router := gin.New()
	router.Use(h.ServiceErrorMiddleware())
	router.POST("/v1/alpha/search", func(c *gin.Context) {
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		h.CodexAlphaSearchHandler(c)
	})
	for _, input := range []string{
		`[{"role":"user","content":"private-business-text"},{"type":"reasoning","encrypted_content":"private-cipher"}]`,
		`[{"role":"user","content":[{"type":"input_image","image_url":"https://example.invalid/private-image"}]}]`,
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/alpha/search", strings.NewReader(searchInputTestBody(input, false))))
		require.Equal(t, 400, response.Code, response.Body.String())
	}
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 2, "record each failed request once")
	causes := make(map[string]bool)
	for _, event := range page.Items {
		require.NotNil(t, event.SearchInput)
		require.Equal(t, "validation", event.Stage)
		require.Equal(t, "bad_request", event.Code)
		require.Equal(t, "not_started", gjson.GetBytes(event.UpstreamInfo, "transport").String())
		causes[event.DiagnosticCause] = true
		if event.SearchInput.ItemType == "reasoning" {
			require.Equal(t, 1, event.SearchInput.ItemIndex)
		}
		raw, err := json.Marshal(event)
		require.NoError(t, err)
		require.NotContains(t, string(raw), "private-")
	}
	require.True(t, causes["search_input:encrypted_history_requires_commands:reasoning"])
	require.True(t, causes["search_input:unsupported_content_type:message"])
	require.Empty(t, upstream.snapshot())
	require.Zero(t, account.ActiveRequests)
	h.db.FlushUsageLogs()
	usage, err := h.db.ListRecentUsageLogs(t.Context(), 10)
	require.NoError(t, err)
	require.Empty(t, usage, "validation errors must not create inference or billing records")
}
