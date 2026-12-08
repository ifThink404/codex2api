package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCRepairsLegacyAdditionalToolsRoleOnly(t *testing.T) {
	for _, transport := range []bool{false, true} {
		for _, role := range []string{"", `,"role":null`, `,"role":""`, `,"role":"developer"`} {
			body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","input":[{"type":"additional_tools"%s,"tools":[{"type":"namespace","name":"functions","description":"","tools":[{"type":"function","name":"js","parameters":{"type":"object","properties":{"id":{"const":9007199254740993123}}}}]}]},{"type":"function_call","name":"js","namespace":"functions","call_id":"call-1","arguments":"{}"},{"type":"function_call_output","call_id":"call-1","output":"ok"}]}`, role))
			out, diag, err := prepareSIWCRequest(body, transport)
			require.NoError(t, err)
			if role == `,"role":"developer"` {
				require.Zero(t, diag.ToolRolesRepaired)
			} else {
				require.Equal(t, 1, diag.ToolRolesRepaired)
			}
			require.Equal(t, "developer", gjson.GetBytes(out, "input.0.role").String())
			for _, path := range []string{"input.0.tools", "input.1", "input.2"} {
				require.JSONEq(t, gjson.GetBytes(body, path).Raw, gjson.GetBytes(out, path).Raw)
			}
			require.False(t, gjson.GetBytes(out, "input.1.role").Exists(), "function calls must not become messages")
			require.False(t, gjson.GetBytes(out, "input.2.role").Exists(), "tool outputs must not become messages")
			second, _, err := prepareSIWCRequest(out, transport)
			require.NoError(t, err)
			require.JSONEq(t, string(out), string(second), "repeated adaptation must not add duplicate declarations")
		}
	}
}

func TestSIWCHandlerLazyToolRequests(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, chat := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/chat=%t", mode, chat), func(t *testing.T) {
				h, _, a, m := siwcTestHandler(t)
				h.store.SetSchedulerEngine("legacy")
				h.store.SetLazyMode(true)
				a.SIWCTransport = mode
				a.SIWCExpiresAt = time.Now().Add(time.Hour)
				m.validateToolRole = true
				body := `{"model":"gpt-6-astra","input":"hello","tools":[{"type":"function","name":"js","parameters":{"type":"object","properties":{}}}],"stream":false}`
				endpoint := "/v1/responses"
				if chat {
					endpoint = "/v1/chat/completions"
					body = `{"model":"gpt-6-astra","messages":[{"role":"user","content":"hello"}],"tools":[{"type":"function","function":{"name":"js","parameters":{"type":"object","properties":{}}}}],"stream":false}`
				}
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body)).WithContext(ctx)
				if chat {
					h.ChatCompletions(c)
				} else {
					h.Responses(c)
				}
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				require.Contains(t, w.Body.String(), "ok")
				seen := m.snapshot()
				require.Len(t, seen, 1, "no retries required for a valid tool declaration")
				require.Equal(t, "developer", gjson.GetBytes(seen[0].Body, "input.0.role").String())
				require.Zero(t, a.GetActiveRequests())
			})
		}
	}
}

func TestSIWCLegacyToolHistorySurvivesTransportSwitch(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	m.validateToolRole = true
	body := `{"model":"gpt-6-astra","input":[{"type":"additional_tools","tools":[{"type":"function","name":"js","parameters":{"type":"object"}}]},{"role":"user","content":[{"type":"input_file","filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0="}]}],"stream":true}`
	first := siwcTestCall(t, e, a, t.Name(), body)
	a.SIWCTransport = "http"
	second := siwcTestCall(t, e, a, t.Name(), siwcTestBody(first, "remember the file"))
	a.SIWCTransport = "ws"
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(second, "continue"))
	seen := m.snapshot()
	require.Len(t, seen, 3)
	for _, i := range []int{0, 1} {
		require.Equal(t, "developer", gjson.GetBytes(seen[i].Body, "input.0.role").String())
		require.Contains(t, string(seen[i].Body), "JVBERi0=")
	}
	require.Equal(t, first, gjson.GetBytes(seen[2].Body, "previous_response_id").String())
	require.NotContains(t, string(seen[2].Body), "JVBERi0=", "returning to the original WS should still send only its unseen delta")
}
